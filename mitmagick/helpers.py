# ── mitmagick/helpers.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# helper — stateless utilities
# ─────────────────────────────────────────────
class helper:
    """Stateless helper utilities, grouped here as static methods: settings
    I/O, theme, raw-HTTP request/response handling, the fuzzer match/filter,
    node data-in/out computation, editor URL-encoding, and the tech-scan
    fingerprint. Module-level aliases below keep existing callers working."""

    @staticmethod
    def load_settings() -> dict:
        """Load the saved settings merged over the defaults, returning the
        defaults if the file is missing or unreadable."""
        if SETTINGS_FILE.exists():
            try:
                saved = json.loads(SETTINGS_FILE.read_text(encoding='utf-8'))
                merged = dict(DEFAULT_SETTINGS)
                merged.update(saved)
                for k in RETIRED_SETTINGS:
                    merged.pop(k, None)
                # The Servitor (OAST) settings were renamed collab_* ->
                # servitor_*. Carry a saved config over to the new keys and
                # drop the stale ones, so an upgrade keeps the user's server,
                # ports and domains.
                for k in [k for k in merged if k.startswith('collab_')]:
                    new = 'servitor_' + k[len('collab_'):]
                    if new not in saved:
                        merged[new] = merged[k]
                    merged.pop(k, None)
                # The custom 'wizard-ai' Ollama model was removed — a saved copy
                # of that name no longer refers to anything, so clear it (the
                # Wizard persona now applies to any standard model).
                if merged.get('wizard_model') == 'wizard-ai':
                    merged['wizard_model'] = ''
                return merged
            except Exception:
                dbg_warn('settings file unreadable; using defaults', cat='settings')
        return dict(DEFAULT_SETTINGS)

    @staticmethod
    def save_settings(data: dict):
        """Persist the settings dict to the settings file (best effort)."""
        try:
            SETTINGS_DIR.mkdir(parents=True, exist_ok=True)
            SETTINGS_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                                     encoding='utf-8')
        except Exception:
            dbg_exc('saving settings file', cat='settings')

    @staticmethod
    def apply_font_size(size):
        """Rescale the shared font tuples; takes effect as widgets are created."""
        size = max(7, min(14, int(size)))
        C['font']   = (C['font'][0], size)
        C['font_b'] = (C['font'][0], size, 'bold')
        C['mono']   = (C['mono'][0], size + 1)

    @staticmethod
    def apply_theme(root):
        """Configure the ttk styles to match the Chicago-95 look for the app's
        notebook, frames, labels and buttons."""
        style = ttk.Style(root)
        style.theme_use('default')
        # Solid-black tree disclosure triangles. The 'default' theme draws only a
        # thin hollow outline (its indicator 'foreground' won't fill it), so
        # replace the indicator element with filled triangle images: ▶ closed,
        # ▼ open, and a blank for leaves. Images are stashed on `root` so Tk
        # doesn't garbage-collect them. Only the Site Structure tree (show='tree')
        # has indicators — header-only trees are unaffected.
        try:
            # Draw the n×n triangle on a taller (h px) transparent canvas so it
            # lines up vertically with the 16px row icons — i.e. the triangle sits
            # in the MIDDLE of the row, not at its top.
            def _tri(direction, img=None, n=9, h=16):
                """A solid text-coloured triangle (n×n) centred in an n-wide,
                h-tall PhotoImage with a transparent background; `img` repaints an
                existing one when the style changes."""
                if img is None:
                    img = tk.PhotoImage(width=n, height=h)
                    for y in range(h):
                        for x in range(n):
                            img.transparency_set(x, y, True)
                c = (n - 1) / 2
                y0 = (h - n) // 2            # vertical offset to centre it
                for ty in range(n):
                    for x in range(n):
                        inside = (x <= (n - 1) - 2 * abs(ty - c)
                                  if direction == 'right'
                                  else ty <= (n - 1) - 2 * abs(x - c))
                        if inside:
                            img.put(C['black'], (x, y0 + ty))
                return img
            imgs = getattr(root, '_tree_indicator_imgs', None)
            if imgs is not None:        # already set up: only the colour changes
                _tri('right', imgs[0])
                _tri('down', imgs[1])
            else:
                blank = tk.PhotoImage(width=9, height=16)
                for _y in range(16):
                    for _x in range(9):
                        blank.transparency_set(_x, _y, True)
                closed, opened = _tri('right'), _tri('down')
                root._tree_indicator_imgs = (closed, opened, blank)
                style.element_create('Treeitem.blackindicator', 'image', closed,
                                     ('user1', '!user2', opened),
                                     ('user2', blank),
                                     sticky='w', width=15)
                style.layout('Treeview.Item', [
                    ('Treeitem.padding', {'sticky': 'nswe', 'children': [
                        ('Treeitem.blackindicator', {'side': 'left', 'sticky': ''}),
                        ('Treeitem.image', {'side': 'left', 'sticky': ''}),
                        ('Treeitem.text', {'sticky': 'nswe'}),
                    ]}),
                ])
        except Exception:
            pass
        # Treeview selection: use the app's own selection colours (navy / white) —
        # the same as every Listbox and picker — instead of the ttk default's
        # off-theme blue-grey (#4a6984). Applies to every ttk.Treeview: the Site
        # Structure tree, the Fuzzer results table and the Proxy History table.
        style.map('Treeview',
                  background=[('selected', C['sel_bg'])],
                  foreground=[('selected', C['sel_fg'])])
        style.configure('Treeview', background=C['tree_bg'],
                        fieldbackground=C['tree_bg'], foreground=C['black'])
        style.configure('Treeview.Heading', background=C['heading_bg'],
                        foreground=C['black'])
        style.map('Treeview.Heading', background=[('active', C['active_bg'])])
        style.configure('TPanedwindow', background=C['heading_bg'])
        style.configure('Sash', background=C['heading_bg'])
        style.configure('TSeparator', background=C['heading_bg'])
        # Drop the ttk 'Treeview.field' element (keep only the tree area), so no
        # focus ring — a 1px border drawn in the focus/selection colour around the
        # widget's edges when it's clicked — appears on any Treeview (Site Structure
        # tree, Fuzzer results, History table). The row-selection stripe is
        # unaffected; the recessed frame now comes from a sunken container frame
        # around each tree (see panels/dialogs/proxy).
        try:
            style.layout('Treeview', [('Treeview.treearea', {'sticky': 'nswe'})])
        except Exception:
            pass
        style.configure('TFrame', background=C['bg'])
        style.configure('TLabel', background=C['bg'], foreground=C['black'], font=C['font'])
        style.configure('TButton', background=C['btn'], foreground=C['black'],
                        relief='raised', font=C['font'], padding=(4, 2))
        style.map('TButton', relief=[('pressed', 'sunken')])
        style.configure('TNotebook', background=C['bg'], borderwidth=1)
        # padding y=6 (not 2) makes the tab strip tall enough that a placed
        # Options dropdown (Node Inspector, 23px) clears the content below with
        # the same 4px gap the Site Structure panel leaves under its Options
        # button — otherwise the button overhangs into the first content row. The
        # Settings notebook inherits the same roomier tabs.
        style.configure('TNotebook.Tab', background=C['bg'], foreground=C['black'],
                        font=C['font'], padding=(6, 6))
        style.map('TNotebook.Tab',
                  background=[('selected', C['window'])],
                  relief=[('selected', 'sunken')])
        # Drop the dotted focus ring drawn around a selected notebook tab's label by
        # rebuilding the Tab layout without the 'Notebook.focus' element.
        try:
            style.layout('TNotebook.Tab', [
                ('Notebook.tab', {'sticky': 'nswe', 'children': [
                    ('Notebook.padding', {'side': 'top', 'sticky': 'nswe', 'children': [
                        ('Notebook.label', {'side': 'top', 'sticky': ''}),
                    ]}),
                ]}),
            ])
        except Exception:
            pass
        # Tk's stock <<TraverseIn>> binding selects an entry's whole text whenever
        # focus traverses into it — which ttk.Notebook does on every tab switch,
        # leaving the first field of the page highlighted. Keep just the caret.
        for cls in ('Entry', 'Spinbox', 'TEntry', 'TSpinbox', 'TCombobox'):
            root.bind_class(cls, '<<TraverseIn>>',
                            lambda e=None: e.widget.icursor('end') if e else None)
        # Mouse wheel over a single-line field. A plain text line (Entry) pans
        # SIDEWAYS — the wheel is the only pointer gesture that scrolls a one-row
        # box, so it reveals text that runs off the right edge (wheel down →
        # right, up → left). A field that carries its own up/down arrows
        # (Spinbox — e.g. the Fuzzer's Delay) instead steps its VALUE, exactly as
        # clicking those arrows would (wheel up = ▲, wheel down = ▼). Both cover
        # X11 (Button-4/5) and Windows/macOS (MouseWheel, delta ±120); 'break'
        # keeps the gesture on the field, off any scrollable parent. Only the tk
        # 'Entry'/'Spinbox' classes (what the app actually uses — ttk is only the
        # Treeview) are bound, with a plain bind_class so re-running on each
        # restyle REPLACES rather than stacks (neither class binds the wheel by
        # default). ttk's own TSpinbox/TCombobox keep their native wheel step.
        # Each callback takes e=None and bails on a missing event: Tk can fire a
        # just-rebound class binding with empty %-substitutions (e.g. right after
        # a restyle swaps the command), which would otherwise call it argless.
        def _entry_hscroll(e, step):
            if e is not None:
                try:
                    e.widget.xview_scroll(step, 'units')
                except tk.TclError:
                    pass
            return 'break'

        def _spin_step(e, up):
            if e is not None:
                try:
                    e.widget.invoke('buttonup' if up else 'buttondown')
                except tk.TclError:
                    pass
            return 'break'

        root.bind_class('Entry', '<Button-4>',
                        lambda e=None: _entry_hscroll(e, -1))
        root.bind_class('Entry', '<Button-5>',
                        lambda e=None: _entry_hscroll(e, 1))
        root.bind_class('Entry', '<MouseWheel>',
                        lambda e=None: _entry_hscroll(e, 1 if e and e.delta < 0
                                                      else -1))
        root.bind_class('Spinbox', '<Button-4>',
                        lambda e=None: _spin_step(e, True))
        root.bind_class('Spinbox', '<Button-5>',
                        lambda e=None: _spin_step(e, False))
        root.bind_class('Spinbox', '<MouseWheel>',
                        lambda e=None: _spin_step(e, bool(e) and e.delta > 0))
        # Multi-line text boxes: ONE unified wheel, replacing Tk's stock Text
        # bindings so every box behaves the same — wheel scrolls vertically,
        # Shift+wheel (and a horizontal wheel, X11 buttons 6/7) scrolls sideways
        # through the stable horizontal pan, never Tk's native pan (which only
        # moved the longest on-screen line and tore the view). Handlers live in
        # hscroll.py so the splash, which loads that file alone, shares them.
        for _seq, _fn in (
                ('<MouseWheel>', on_text_wheel_vertical),
                ('<Button-4>', on_text_wheel_vertical),
                ('<Button-5>', on_text_wheel_vertical),
                ('<Shift-MouseWheel>', on_text_wheel_horizontal),
                ('<Shift-Button-4>', on_text_wheel_horizontal),
                ('<Shift-Button-5>', on_text_wheel_horizontal),
                ('<Button-6>', on_text_wheel_horizontal),     # horizontal wheel /
                ('<Button-7>', on_text_wheel_horizontal)):    # trackpad, where Tk has it
            try:
                root.bind_class('Text', _seq, _fn)
            except tk.TclError:
                pass                       # this Tk build lacks that button number
        # Opening a window or switching a notebook tab must NEVER auto-select a
        # textbox/field: a ttk.Notebook otherwise pushes keyboard focus into the
        # new page's first focusable widget (e.g. the Proxy tab's port spinbox).
        # Park focus on the toplevel instead, so nothing is focused until the user
        # clicks it — this also keeps the dotted focus ring off buttons.
        def _park_focus(w):
            """Move focus off the tab's first field onto its toplevel (best
            effort — the window may already be gone)."""
            try:
                if w.winfo_exists():
                    w.winfo_toplevel().focus_set()
            except tk.TclError:
                pass
        root.bind_class('TNotebook', '<<NotebookTabChanged>>',
                        lambda e=None: e.widget.after_idle(_park_focus, e.widget)
                        if e else None)
        root.configure(bg=C['bg'])

    @staticmethod
    def parse_raw_request(raw: str, base_url: str):
        """Parse a textual HTTP/1.1 request into (method, url, headers, body).
        `base_url` supplies the default scheme + host if the request line uses a
        relative path. Returns None on a malformed request line."""
        lines = raw.replace('\r\n', '\n').split('\n')
        if not lines or not lines[0].strip():
            return None
        m = re.match(r'^(\S+)\s+(\S+)(?:\s+HTTP/\d\.\d)?\s*$', lines[0].strip())
        if not m:
            return None
        method = m.group(1).upper()
        path = m.group(2)

        headers: dict = {}
        i = 1
        while i < len(lines) and lines[i].strip():
            if ':' in lines[i]:
                k, v = lines[i].split(':', 1)
                headers[k.strip()] = v.strip()
            i += 1
        # The body is taken from `raw` verbatim (only the head's CRLFs are
        # normalised) so a binary body's \r\n bytes survive byte-exact.
        sep = re.search(r'\r?\n[ \t]*\r?\n', raw)
        body = raw[sep.end():] if (sep and i + 1 < len(lines)) else ''
        # Trim a single trailing newline from the editor without losing
        # intentional blank lines mid-body.
        if body.endswith('\n'):
            body = body[:-1]

        bp = urlparse(base_url) if base_url else None
        if path.startswith(('http://', 'https://')):
            url = path
        else:
            host = headers.get('Host') or (bp.netloc if bp else '')
            scheme = (bp.scheme if bp and bp.scheme else 'https')
            url = f'{scheme}://{host}{path}'
        return method, url, headers, body

    @staticmethod
    def parse_raw_response(raw: str):
        """Parse a textual HTTP/1.1 response into (status, reason, headers, body).
        Returns None on a malformed status line."""
        lines = raw.replace('\r\n', '\n').split('\n')
        if not lines:
            return None
        m = re.match(r'^HTTP/\d\.\d\s+(\d+)\s*(.*)$', lines[0].strip())
        if not m:
            return None
        status = int(m.group(1))
        reason = m.group(2).strip()

        headers: dict = {}
        i = 1
        while i < len(lines) and lines[i].strip():
            if ':' in lines[i]:
                k, v = lines[i].split(':', 1)
                headers[k.strip()] = v.strip()
            i += 1
        body = '\n'.join(lines[i + 1:]) if i + 1 < len(lines) else ''
        return status, reason, headers, body

    @staticmethod
    def format_raw_response(r) -> str:
        """Format a requests Response as a raw HTTP/1.1 response string."""
        lines = [f'HTTP/1.1 {r.status_code} {r.reason}']
        for k, v in r.headers.items():
            lines.append(f'{k}: {v}')
        lines.append('')
        # Byte-faithful: requests' r.text would replace undecodable bytes (and
        # guess charsets); binary bodies show 1 byte → 1 char instead.
        text, binary = body_text(r.content, r.headers.get('Content-Type', ''))
        lines.append(text if binary else InfoPanel._pretty_body(text))
        return '\n'.join(lines)

    @staticmethod
    def _encode_for_header(plain, wire, headers, coding, binary=False):
        """A request body under a Content-Encoding header: `wire` (the body as
        typed, byte-for-byte) is sent as-is when it already decodes with that
        coding (still compressed / raw); otherwise the body is the decoded
        plaintext (e.g. shown 'decoded from gzip'), so its bytes (UTF-8, or
        1 char → 1 byte when `binary`) are re-encoded with encode_body
        (proxy.py). A coding this install can't produce → the typed bytes
        unchanged. requests recomputes Content-Length."""
        dec, enc = globals().get('decode_body'), globals().get('encode_body')
        if dec is None or enc is None:
            return wire
        try:
            if dec(wire, headers)[2]:
                return wire
            return enc(body_bytes(plain, binary), coding)
        except Exception:
            dbg_warn('body content-encoding transform failed', cat='http',
                     coding=coding)
            return wire

    @staticmethod
    def send_raw_request(raw: str, base_url: str, timeout: float = 15.0,
                         csrf=None, auth=None, body=None, body_binary=None,
                         follow_redirects=False):
        """Send a textual HTTP/1.1 request. Returns (response_or_None, raw_text).

        When `csrf` is given (feature #7) and the body carries an anti-CSRF token,
        a FRESH token is fetched and substituted before sending — so replay/fuzz
        isn't rejected by a stale token. `csrf` is a dict:
            {'fields': [names], 'source_url': url_to_GET_for_a_fresh_token}
        `source_url` defaults to the request's Referer, else the request URL.

        When `auth` is a credential dict (feature #8), NTLM / mTLS transport knobs
        (an auth handler / client cert / CA bundle) are applied; header-based auth
        types are expressed in the raw request itself and need nothing here.

        `body` (bytes) overrides the body parsed from `raw` and is sent exactly
        (the Repeater passes wire_body(): unedited → the original bytes).

        `follow_redirects` (default False) lets requests follow 3xx redirects so
        the returned response/text is the final hop; off by default so a redirect
        is captured as-is (the Repeater/Fuzzer expose it as a toggle)."""
        if not REQUESTS_AVAILABLE:
            return None, '[requests not installed: pip install requests]'
        parsed = parse_raw_request(raw, base_url)
        if not parsed:
            dbg_warn('raw request parse failed', cat='http')
            return None, '[Could not parse request — first line must be: METHOD path HTTP/1.1]'
        wire = body                   # exact body bytes from the caller, if any
        method, url, headers, body = parsed
        if wire is not None:
            # The CSRF refresh below works on text: only a UTF-8 body takes it.
            try:
                body = bytes(wire).decode('utf-8')
            except UnicodeDecodeError:
                body = ''
        text_body = body
        # Anti-CSRF auto-refresh: pull a fresh token from the source page and
        # swap it into the body when the body carries one.
        if csrf and body:
            fields = csrf.get('fields') or []
            if csrf_body_has_token(body, fields):
                src = (csrf.get('source_url')
                       or next((v for k, v in headers.items()
                                if k.lower() == 'referer'), '') or url)
                fresh = helper._fetch_csrf_tokens(src, fields, headers, timeout)
                if fresh:
                    body = csrf_refresh_body(body, fresh)
        # Let requests recompute Host / Content-Length.
        headers = {k: v for k, v in headers.items()
                   if k.lower() not in ('host', 'content-length')}
        apply_anon(headers)                     # anonymise UA/client hints when ON
        inject_custom_headers(headers)          # user's "Add Headers" on every send
        inject_replace_headers(headers)         # then "Replace Headers" (authoritative)
        apply_force_fresh(headers)              # then strip cache validators if ON
        # Only ask for codings requests can decode (a browser copy's `br, zstd`
        # would come back as compressed junk). proxy.py defines it later in the
        # shared namespace, hence the lookup.
        narrow = globals().get('_narrow_accept_encoding')
        if narrow is not None:
            narrow(headers)
        # Transport-level auth for NTLM / mTLS (feature #8).
        send_kwargs = {'timeout': timeout, 'verify': False,
                       'allow_redirects': bool(follow_redirects)}
        note = ''
        if auth:
            akw = auth_requests_kwargs(auth)
            if akw.get('_auth_error'):
                note = f'\n[auth: {akw["_auth_error"]} — sent unauthenticated]'
            send_kwargs.update(_clean_auth_kwargs(akw))
        # A body shown byte-faithfully (control pictures present) or a request
        # declaring a Content-Encoding is binary: each char ≤ U+00FF is one byte.
        # Anything else is text, sent as UTF-8.
        data = None
        if wire is not None:
            data = bytes(wire) if body == text_body else body.encode('utf-8')
            if not data:
                data = None
        elif body:
            data = body_from_text(body, False, headers)
        # Apply the 'Send body as CRLF' toggle (the sole control): OFF sends the
        # body byte-faithfully, ON promotes a Tk box's LF to CRLF — requests
        # recomputes Content-Length.
        if data is not None:
            data = crlf_body_bytes(data, headers, body_binary)
        _u = urlparse(url)
        dbg_info('http send', cat='http', method=method, host=_u.hostname or '',
                 path=_u.path or '/', query_len=len(_u.query),
                 body_len=(len(data) if data else 0), has_auth=bool(auth),
                 redirects=bool(follow_redirects))
        try:
            r = upstream_request(method, url, headers=headers, data=data,
                                 **send_kwargs)    # honours 'Use system proxy'
        except Exception as e:
            dbg_warn('http send failed', cat='http', method=method,
                     host=_u.hostname or '', err=e)
            return None, f'[Send error: {e}]'
        dbg_ok('http response', cat='http', method=method, status=r.status_code,
               resp_len=len(r.content or b''))
        return r, format_raw_response(r) + note

    @staticmethod
    def _fetch_csrf_tokens(source_url, field_names, headers=None, timeout=15.0):
        """GET `source_url` and extract its anti-CSRF tokens (feature #7). Best-
        effort: returns {} on any failure. Reuses the caller's Cookie so the
        fetched token is valid for the same session."""
        return helper._fetch_csrf_tokens_ex(source_url, field_names,
                                             headers, timeout)[0]

    @staticmethod
    def _fetch_csrf_tokens_ex(source_url, field_names, headers=None, timeout=15.0):
        """Like _fetch_csrf_tokens, but returns (tokens, error) so the caller can
        tell a failed request apart from a page that simply carried no token.
          • error is None on a clean fetch — `tokens` may still be {} when the
            response held no anti-CSRF field.
          • error is a short 'Type: message' string when the request could not be
            made at all (no HTTP engine, no URL, or a network/TLS/proxy/DNS error),
            and `tokens` is {}."""
        tokens, _cookies, err = helper._fetch_csrf_material(
            source_url, field_names, headers, timeout)
        return tokens, err

    @staticmethod
    def _fetch_csrf_material(source_url, field_names, headers=None, timeout=15.0):
        """GET `source_url` and return (body_tokens, cookies, error):
          • body_tokens — anti-CSRF tokens found in the HTML (form inputs / meta),
          • cookies      — {name: value} the response SET via Set-Cookie (across any
            redirects), so an anti-CSRF COOKIE (e.g. a non-session csrfKey), which
            is delivered as a header and never as a form field, is captured too,
          • error        — None on a clean fetch, else a short 'Type: message'.
        Only the session credentials (Cookie / Authorization) and User-Agent are
        reused, so the fetched token/cookie is valid for the same session."""
        if not REQUESTS_AVAILABLE:
            return {}, {}, 'the HTTP engine (requests) is not available'
        if not source_url:
            return {}, {}, 'no token-page URL to fetch (no Referer and no target URL)'
        h = {}
        for k, v in (headers or {}).items():
            if k.lower() in ('cookie', 'user-agent', 'authorization'):
                h[k] = v
        apply_anon(h)                           # anonymise UA/client hints when ON
        inject_custom_headers(h)
        inject_replace_headers(h)
        apply_force_fresh(h)
        try:
            r = upstream_request('GET', source_url, headers=h, timeout=timeout,
                                 verify=False, allow_redirects=True)
        except Exception as e:
            dbg_warn('csrf token-page fetch failed', cat='http', err=e)
            return {}, {}, '%s: %s' % (type(e).__name__, e)
        cookies = {}
        for resp in list(getattr(r, 'history', []) or []) + [r]:
            try:
                for c in resp.cookies:
                    cookies[c.name] = c.value
            except Exception:
                dbg_exc('reading Set-Cookie from csrf page', cat='http')
        toks = find_csrf_tokens(r.text, field_names)
        dbg('csrf material fetched', cat='http', status=r.status_code,
            tokens=len(toks), cookies=len(cookies))
        return toks, cookies, None

    @staticmethod
    def split_req_body(raw: str):
        """Split a raw HTTP request into (headers_part, body_part) at the first
        blank line, so the request line + headers and the body can be shown in
        separate editors. Returns (raw, '') when there is no blank line."""
        norm = (raw or '').replace('\r\n', '\n')
        if '\n\n' in norm:
            head, body = norm.split('\n\n', 1)
            return head, body
        return norm, ''

    @staticmethod
    def combine_req_body(req_text: str, body_text: str) -> str:
        """Join a request editor (request line + headers) with a separate Body
        box into one raw HTTP request. The Body box is authoritative: when it
        has content it is placed after a single blank line and any body still
        present in the request editor is dropped; when it is empty the request
        editor is returned unchanged (so an inline body keeps working)."""
        body = (body_text or '').replace('\r\n', '\n')
        if body.endswith('\n'):
            body = body[:-1]
        if not body:
            return req_text
        head = (req_text or '').replace('\r\n', '\n').split('\n\n', 1)[0].rstrip('\n')
        return head + '\n\n' + body

    @staticmethod
    def _make_int_matcher(spec):
        """Compile a comma-separated ints/ranges spec ('200,301,400-499') into a
        predicate match(value)->bool. Returns None for an empty spec (no
        constraint). Ranges stay lazy so a huge size range is cheap."""
        ranges, exact = [], set()
        for tok in (spec or '').replace(' ', '').split(','):
            if not tok:
                continue
            if '-' in tok[1:]:
                a, b = tok[:tok.index('-', 1)], tok[tok.index('-', 1) + 1:]
                try:
                    ranges.append((int(a), int(b)))
                except ValueError:
                    dbg('skipping malformed range in matcher spec', cat='helpers')
            else:
                try:
                    exact.add(int(tok))
                except ValueError:
                    dbg('skipping malformed value in matcher spec', cat='helpers')
        if not ranges and not exact:
            return None
        def match(v):
            """True if `v` is one of the exact values or within a range."""
            return v is not None and (
                v in exact or any(lo <= v <= hi for lo, hi in ranges))
        return match

    @staticmethod
    def _passes_filters(status, size, mc, ms, fc, fs):
        """ffuf semantics: an explicit filter (fc/fs) excludes; an explicit match
        (mc/ms) is a required whitelist. Each matcher is None when unset."""
        if fc and status is not None and fc(status):
            return False
        if fs and size is not None and fs(size):
            return False
        if mc and not mc(status):
            return False
        if ms and not ms(size):
            return False
        return True

    @staticmethod
    def compute_data_in(node: 'SiteNode') -> dict:
        """GET + POST parameters that produced this node (data entering it)."""
        get = {k: list(v) for k, v in (node.get_params or {}).items()}
        # Backfill from the actual request/URL query, in case get_params was empty.
        src = node.req_url or node.url or ''
        try:
            for k, v in parse_qs(urlparse(src).query, keep_blank_values=True).items():
                get.setdefault(k, v)
        except Exception:
            dbg_exc('parsing node query string for data-in', cat='helpers')
        post = {k: list(v) if isinstance(v, list) else v
                for k, v in (node.post_params or {}).items()}
        return {'GET': get, 'POST': post}

    @staticmethod
    def _encode_value(text, mode):
        """Encode a whole string per `mode`: 'url' (percent-encode every byte),
        'hex' (lowercase hex of the UTF-8 bytes), 'base64' (standard base64), or
        '' / None (unchanged). Used for fuzzer payloads."""
        if not mode or not text:
            return text
        if mode == 'url':
            return quote(text, safe='')
        if mode == 'hex':
            return text.encode('utf-8', 'replace').hex()
        if mode == 'base64':
            return base64.b64encode(text.encode('utf-8', 'replace')).decode('ascii')
        return text

    @staticmethod
    def fingerprint_target(url: str, should_stop=None, mode=None,
                           passive=True, active=True) -> str:
        """Technology fingerprint, scoped by scan mode. HTTP header/body
        signatures always run; the remaining probes are gated by the mode's
        'tech_probes' set (see SCAN_MODES). Stealth keeps to passive probes
        (signature/engine technology detection, security headers, the TLS
        certificate and DNS records); Normal adds the port/service scan, web
        fingerprint and WAF detection; Aggressive additionally pulls WHOIS and
        brute-forces common paths, OPTIONS and active WAF fingerprinting. Each
        probe runs in parallel and is silently skipped on failure. Probe output
        is reported by what it found, not by the engine that found it."""
        # Probe set is chosen by the Passive / Active groups (Manage tech-scan),
        # not the old intensity mode: passive reads what the server returns, active
        # sends the path / port / OPTIONS / WAF probes.
        allow = set()
        if passive:
            allow |= PASSIVE_PROBES
        if active:
            allow |= ACTIVE_PROBES
        parsed = urlparse(url)
        host = parsed.hostname or ''
        scheme = (parsed.scheme or 'http').lower()
        port = parsed.port or (443 if scheme == 'https' else 80)

        dbg_info('fingerprint target', cat='helpers', host=host, port=port,
                 scheme=scheme, passive=passive, active=active)
        # HTTP runs first (synchronously) because Wappalyzer reuses the response.
        http_text, http_response = _fp_probe_http(url)

        sections: dict[str, str] = {'http': http_text}
        lock = threading.Lock()

        def run(name, fn, *args):
            """Run one probe `fn`, capturing errors, and store its section text
            under `name` (thread-safe)."""
            try:
                res = fn(*args)
            except Exception as e:
                dbg_warn('fingerprint probe failed', cat='helpers', probe=name, err=e)
                res = f'── {name} ──\n  (error: {e})'
            with lock:
                sections[name] = res

        # Build the probe set for this mode. Each entry only runs when its name
        # is allowed by the mode AND its dependency (tool / response) is present.
        jobs: list[tuple[str, callable, tuple]] = []
        if 'wapp' in allow and WAPPALYZER_AVAILABLE and http_response is not None:
            jobs.append(('wapp', _fp_probe_wappalyzer, (url, http_response)))
        if 'techcli' in allow and (shutil.which('httpx')
                or shutil.which('httpx-toolkit') or shutil.which('webanalyze')):
            jobs.append(('techcli', _fp_probe_tech_cli, (url,)))
        # Passive, dependency-free signal (reuses the landing response / sockets).
        if 'sec_headers' in allow and http_response is not None:
            jobs.append(('sech', _fp_probe_sec_headers, (http_response,)))
        if 'tls' in allow and host and (scheme == 'https' or port == 443):
            jobs.append(('tls', _fp_probe_tls, (host, port)))
        if 'http_versions' in allow and host:
            jobs.append(('httpver', _fp_probe_http_versions,
                         (host, port, http_response)))
        if 'dns' in allow and host:
            jobs.append(('dns', _fp_probe_dns, (host,)))
        if 'cname' in allow and host:
            jobs.append(('cname', _fp_probe_cname, (host,)))
        if 'whois' in allow and host:
            jobs.append(('whois', _fp_probe_whois, (host,)))
        if 'favicon' in allow:
            jobs.append(('favicon', _fp_probe_favicon, (url,)))
        if 'site_meta' in allow:
            jobs.append(('sitemeta', _fp_probe_site_meta, (url,)))
        if 'cms_version' in allow:
            jobs.append(('cmsver', _fp_probe_cms_version, (url,)))
        if 'wafw00f' in allow and shutil.which('wafw00f'):
            jobs.append(('wafw00f', _fp_probe_wafw00f, (url,)))
        if 'ports' in allow and host:
            jobs.append(('ports', _fp_probe_ports, (host,)))
        if 'whatweb' in allow and shutil.which('whatweb'):
            jobs.append(('whatweb', _fp_probe_whatweb, (url,)))
        if 'nmap' in allow and shutil.which('nmap') and host:
            jobs.append(('nmap', _fp_probe_nmap, (host,)))
        # Aggressive-only intrusive probes.
        if 'common_paths' in allow:
            jobs.append(('paths', _fp_probe_common_paths, (url,)))
        if 'options' in allow:
            jobs.append(('options', _fp_probe_options, (url,)))
        if 'waf' in allow:
            jobs.append(('waf', _fp_probe_waf, (url, http_response)))

        threads = []
        for name, fn, args in jobs:
            t = threading.Thread(target=run, args=(name, fn) + args, daemon=True)
            t.start()
            threads.append(t)

        # Poll instead of a blocking join so a cancel (main STOP) returns promptly.
        # The probe threads are daemon threads; an aborted one keeps running
        # harmlessly in the background and its result is simply discarded.
        deadline = time.time() + 300
        while time.time() < deadline and any(t.is_alive() for t in threads):
            if should_stop and should_stop():
                break
            time.sleep(0.2)

        # A single generic note (no tool names) when an optional detection
        # engine this mode would have used isn't installed, so results may be
        # thinner than they could be.
        missing_engine = (
            ('techcli' in allow and not (shutil.which('httpx')
                or shutil.which('httpx-toolkit') or shutil.which('webanalyze')))
            or ('wapp' in allow and not WAPPALYZER_AVAILABLE)
            or ('whatweb' in allow and not shutil.which('whatweb'))
            or ('nmap' in allow and not shutil.which('nmap'))
            or ('wafw00f' in allow and not shutil.which('wafw00f')))

        order = ['http', 'techcli', 'wapp', 'sech', 'httpver', 'tls', 'dns',
                 'cname', 'whois', 'favicon', 'sitemeta', 'cmsver', 'wafw00f',
                 'whatweb', 'ports', 'nmap', 'waf', 'paths', 'options']
        chunks = [sections[n] for n in order
                  if n in sections and sections[n] and sections[n].strip()]
        if missing_engine:
            chunks.append('── Notes ──\n  • Some optional detection engines are '
                          'not installed — results may be incomplete.')
        dbg_ok('fingerprint done', cat='helpers', host=host, sections=len(chunks),
               jobs=len(jobs), missing_engine=bool(missing_engine))
        return '\n\n'.join(chunks)


# Module-level names kept as aliases to the helper methods so the rest
# of the code can keep calling them unqualified.
load_settings = helper.load_settings
save_settings = helper.save_settings
apply_font_size = helper.apply_font_size
apply_theme = helper.apply_theme
parse_raw_request = helper.parse_raw_request
parse_raw_response = helper.parse_raw_response
format_raw_response = helper.format_raw_response
send_raw_request = helper.send_raw_request
split_req_body = helper.split_req_body
combine_req_body = helper.combine_req_body
_make_int_matcher = helper._make_int_matcher
_passes_filters = helper._passes_filters
compute_data_in = helper.compute_data_in
_encode_value = helper._encode_value
fingerprint_target = helper.fingerprint_target


def tree_at_bottom(widget, eps=0.002):
    """True when `widget` (a Treeview/Text/any yview widget) is scrolled to the
    very bottom — i.e. the last row is visible. Used for tail-follow: only
    auto-scroll on a new row when the user is already at the end, so scrolling up
    to read pauses the follow until they return to the bottom. Returns True on
    error or when everything fits (no scrollbar)."""
    try:
        return widget.yview()[1] >= 1.0 - eps
    except Exception:
        return True


def make_diff_record(ident, raw_req, raw_resp, base_url=''):
    """Build a record dict compatible with history_diff / HistoryDiffDialog from
    raw request + response text (splitting each into head/body). Lets the Fuzzer
    and the Node Inspector reuse the History popup's Compare diff. `ident` labels
    the side in the diff header."""
    req_head, req_body = split_req_body(raw_req or '')
    resp_head, resp_body = split_req_body(raw_resp or '')
    parsed = parse_raw_request(raw_req or '', base_url or '')
    method, url = (parsed[0], parsed[1]) if parsed else ('', '')
    return {'id': ident, 'method': method, 'url': url,
            'req_head': req_head, 'req_body': req_body,
            'resp_head': resp_head, 'resp_body': resp_body}


# ── Anti-CSRF config provider (feature #7) ──────────────────────────────────
# A set_history_sink-style hook: the app registers a provider at startup
# (set_csrf_config_provider(app.active_csrf_config)); the Repeater/Fuzzer dialogs
# call get_csrf_config() when their "Auto-refresh CSRF token" toggle is ON and
# pass the result as send_raw_request(..., csrf=...). Default provider = none, so
# behaviour is unchanged until both the toggle is on AND a provider is set.
_CSRF_CONFIG_PROVIDER = None


def set_csrf_config_provider(fn):
    """Register the callable that returns the active anti-CSRF config dict
    ({'fields':[...], 'source_url'?}). Called once at startup by the app."""
    global _CSRF_CONFIG_PROVIDER
    _CSRF_CONFIG_PROVIDER = fn


def get_csrf_config():
    """The current anti-CSRF config from the registered provider, or {} when none
    is set / it errors. Pass the result as send_raw_request(csrf=...)."""
    fn = _CSRF_CONFIG_PROVIDER
    if fn is None:
        return {}
    try:
        return fn() or {}
    except Exception:
        return {}


def delay_value(value, default=0.0) -> float:
    """A per-request delay (seconds, decimals allowed) from a setting or typed
    value, clamped to [0, 600]; anything unreadable is `default`."""
    try:
        return max(0.0, min(600.0, float(value)))
    except (TypeError, ValueError):
        return float(default)


def _fmt_delay(value) -> str:
    """A delay value as compact text for a spinbox ('0', '0.5', '2')."""
    v = delay_value(value)
    return ('%g' % v)


def delay_spinbox(parent, var, width=6):
    """A small number spinner for a request delay in seconds — decimals allowed
    (0.5 = half a second). Same Chicago-95 look as the other spinboxes."""
    return tk.Spinbox(parent, textvariable=var, from_=0.0, to=600.0, increment=0.5,
                      width=width, bg=C['window'], fg=C['black'], relief='sunken',
                      bd=2, font=C['font'])


def exclusive_checks(parent, var, options, command=None, side='left',
                     padx=(0, 8)):
    """Mutually-exclusive options backed by a shared StringVar, drawn with a round
    (radio) indicator — one choice at a time, so a circle, not a checkbox square.
    `options` = [(value, label), …]; clicking one selects it (and can't be cleared
    to empty: the click re-asserts the value). Returns the list of buttons."""
    def pick(value):
        var.set(value)
        if command:
            command()
    cbs = []
    for value, label in options:
        cb = tk.Radiobutton(parent, text=label, variable=var, value=value,
                            command=lambda v=value: pick(v),
                            bg=C['bg'], activebackground=C['bg'],
                            selectcolor=C['window'], highlightthickness=0,
                            takefocus=0, font=C['font'])
        cb.pack(side=side, padx=padx)
        cbs.append(cb)
    return cbs


_pick_pop = None    # the single open scroll-pick popup, app-wide

# A labelled divider row ('—  Crypto  —', see divider()) starts a SECTION; a
# labelled SUB-divider ('–  By type  –', see subdivider()) inside a section starts
# a nested section (a third menu level) holding the rows up to the next one.
_PICK_SECTION_RE = re.compile(r'^—\s+(.+?)\s+—$')
_PICK_SUBSECTION_RE = re.compile(r'^–\s+(.+?)\s+–$')
# An invisible divider row that ends the current section WITHOUT drawing a
# separator, so a lone row can follow a section at the top level (see
# standard_menu_order). Never shown, never pickable.
MENU_END_SECTION = '\u2063'
# The same one level down: ends the current SUB-section, so a row can follow it
# inside its section (see standard_menu_order). Never shown, never pickable.
MENU_END_SUBSECTION = '\u2064'
_MENU_END_MARKS = (MENU_END_SECTION, MENU_END_SUBSECTION)
_PICK_SUB_ARROW = '▸'
_PICK_SUB_DELAY = 150      # ms the pointer rests on a section row before it opens


def _pick_subrows(items, idxs, dividers):
    """The rows of one section: its plain items, plus a nested ('section',
    (label, rows)) per sub-divider holding the items under it."""
    out, cur = [], None
    for i in idxs:
        if i in dividers:
            m = _PICK_SUBSECTION_RE.match(str(items[i]))
            cur = (m.group(1), []) if m else None
            if cur is not None:
                out.append(('section', cur))
            continue
        (cur[1] if cur is not None else out).append(('item', i))
    return [r for r in out if not (r[0] == 'section' and not r[1][1])]


def _pick_sections(items, dividers):
    """Group a popup's rows: each labelled divider becomes ONE section row
    holding the items up to the next divider (sub-dividers inside it nest one
    level deeper). Returns the top-level rows as ('item', index) /
    ('section', (label, rows)) / ('sep', index) — or None when there is nothing
    to group (no sections, or the whole menu is a single section, which would
    only add a click)."""
    rows, cur = [], None
    for i, it in enumerate(items):
        if i in dividers and str(it) == MENU_END_SECTION:
            cur = None                  # back to top level, nothing drawn
            continue
        if i in dividers and str(it) == MENU_END_SUBSECTION:
            if cur is not None:         # back to the section's own level
                cur[1].append(i)
            continue
        if i in dividers:
            m = _PICK_SECTION_RE.match(str(it))
            if m:
                cur = (m.group(1), [])
                rows.append(('section', cur))
            elif cur is not None and _PICK_SUBSECTION_RE.match(str(it)):
                cur[1].append(i)        # a sub-divider stays inside its section
            else:                       # a plain dash line: back to top level
                cur = None
                rows.append(('sep', i))
        elif cur is not None:
            cur[1].append(i)
        else:
            rows.append(('item', i))
    rows = [('section', (r[1][0], _pick_subrows(items, r[1][1], dividers)))
            if r[0] == 'section' else r for r in rows]
    rows = [r for r in rows if not (r[0] == 'section' and not r[1][1])]
    sections = [r for r in rows if r[0] == 'section']
    if not sections or all(r[0] in ('section', 'sep') for r in rows) \
            and len(sections) == 1:
        return None
    return rows


# Text widths in the menu font. Tk's `font measure` costs ~5 ms a call here
# (whatever the string), so a long sectioned list — the GGUF catalog's 160+
# sections — took seconds to open. A Label computes the same width in ~0.01 ms
# (identical results), so widths come from one hidden, never-mapped Label per
# font, and each string is measured once (keyed by the font spec, so a
# style/font change re-measures).
_MEASURE_LABELS = {}
_MEASURE_CACHE = {}


def _menu_measure(text, font=None):
    """Pixel width of `text` in `font` (default: the menu font C['font']) —
    the same value as tkfont.Font(font=font).measure(text), much faster."""
    font = C['font'] if font is None else font
    if not text:
        return 0
    key = (str(font), text)
    w = _MEASURE_CACHE.get(key)
    if w is not None:
        return w
    lab = _MEASURE_LABELS.get(str(font))
    try:
        if lab is None or not lab.winfo_exists():
            raise tk.TclError('no measuring label')
        lab.config(text=text)
    except tk.TclError:           # first use, or its root was destroyed
        lab = _MEASURE_LABELS[str(font)] = tk.Label(
            None, font=font, bd=0, padx=0, pady=0, highlightthickness=0)
        lab.config(text=text)
    w = lab.winfo_reqwidth()
    if len(_MEASURE_CACHE) > 20000:
        _MEASURE_CACHE.clear()
    _MEASURE_CACHE[key] = w
    return w


def fit_text(text, chars, font=None):
    """`text` cut (with a trailing '…') so it is no wider than `chars` '0'
    digits — Tk's width unit — in `font` (default: the menu font). Measured, so
    wide letters can't overflow a fixed-width button the way a character count
    would let them."""
    text = text or ''
    limit = chars * max(1, _menu_measure('0', font))
    if _menu_measure(text, font) <= limit:
        return text
    lo, hi = 0, len(text)
    while lo < hi:                  # the longest prefix that fits with its '…'
        mid = (lo + hi + 1) // 2
        if _menu_measure(text[:mid] + '…', font) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + '…'


class _FastFont:
    """Drop-in for tkfont.Font(font=…) where only .measure() is needed — backed
    by _menu_measure (cached, ~500x faster than Tk's font measure here)."""
    def __init__(self, font):
        self.font = font

    def measure(self, text):
        return _menu_measure(text, self.font)


def _pick_listbox(top, texts, dividers, height, min_width, width_scale=1,
                  fixed_width=None):
    """The raised frame + menu-styled Listbox of one popup level. `width_scale`
    multiplies the measured width (e.g. 2 = twice as wide); `fixed_width`
    (digits) sets it outright, whatever the rows."""
    inner = tk.Frame(top, bg=C['btn'], relief='raised', bd=2)
    inner.pack()
    # Width in '0' digits (Tk's unit), from the rows' MEASURED widths: counting
    # characters under-sizes rows of wide glyphs (—, ☑) or a proportional font.
    zero = max(1, _menu_measure('0'))
    chars = max(-(-_menu_measure(s) // zero) for s in texts)
    width = max(min_width, max(16, min(40, chars + 1))) * max(1, int(width_scale))
    if fixed_width:
        width = int(fixed_width)
    lb = tk.Listbox(inner, height=min(height, len(texts)), width=width,
                    bg=C['btn'], fg=C['black'], font=C['font'], activestyle='none',
                    selectbackground=C['sel_bg'], selectforeground=C['sel_fg'],
                    relief='flat', bd=0, highlightthickness=0, exportselection=False)
    for it in texts:
        lb.insert('end', it)
    for i in dividers:                   # greyed, non-highlighting separator rows
        try:
            lb.itemconfig(i, fg=C['shadow'], selectbackground=C['btn'],
                          selectforeground=C['shadow'])
        except tk.TclError:
            pass
    lb.pack(fill='both', expand=True, pady=(3, 3))   # gap at top & bottom
    # Wheel scrolls vertically; Shift+wheel ONLY horizontally. The widget
    # binding also matches Shift+wheel, so it handles both and 'break's — else
    # the Listbox class binding would scroll the other axis too.
    def _wheel(e, step):
        if e.state & 0x0001:                         # Shift held
            lb.xview_scroll(step * 4, 'units')
        else:
            lb.yview_scroll(step, 'units')
        return 'break'
    lb.bind('<Button-4>', lambda e: _wheel(e, -1))
    lb.bind('<Button-5>', lambda e: _wheel(e, 1))
    lb.bind('<MouseWheel>', lambda e: _wheel(e, -1 if e.delta > 0 else 1))
    lb.bind('<Shift-MouseWheel>', lambda e: _wheel(e, -1 if e.delta > 0 else 1))
    return inner, lb, width


def _pick_fit_rows(top, lb, n, avail_h):
    """Shrink a popup's visible rows so it is never taller than `avail_h` (the
    list stays scrollable)."""
    reqh = top.winfo_reqheight()
    if reqh > avail_h and n > 1:
        rows = max(1, int(lb.cget('height')))
        new_rows = max(1, int(rows * avail_h / reqh))
        if new_rows < rows:
            lb.config(height=new_rows)
            top.update_idletasks()


def _pick_section_text(label, width):
    """'Label        ▸' — the arrow pinned to the right of a `width`-digit row."""
    sp, zero = max(1, _menu_measure(' ')), max(1, _menu_measure('0'))
    free = (width * zero - _menu_measure(label) - _menu_measure(_PICK_SUB_ARROW)
            - sp)
    return label + ' ' * max(2, free // sp) + _PICK_SUB_ARROW


def scroll_pick(anchor, items, on_pick, height=12, min_width=0, at=None,
                divider_idxs=(), keep_scroll=False, width_scale=1, labels=None,
                fixed_width=None):
    """Pop a scrollable, menu-styled list under `anchor` — the same widget + feel as
    the Wizard popup's dropdowns: a gray `tk.Listbox` with a raised border, menu-like
    hover-highlight that follows the cursor, mouse-wheel scroll, and dismissal on
    Escape / outside-click / pointer-leave. `on_pick(value)` fires on selection.
    `at=(x_root, y_root)` opens at that screen point (right-click). `divider_idxs`
    rows are non-selectable group separators (greyed, no highlight, click ignored).
    `keep_scroll` reopens at the scroll position of the last pick (a multi-select
    that reopens per tick, so the list doesn't jump under the cursor).
    `width_scale` multiplies the list's measured width (2 = twice as wide).
    `labels` (parallel to `items`) is the text shown for each row — on_pick still
    gets the item. `fixed_width` (digits) gives every level exactly that width,
    long rows cut with '…', so long names never widen the list.

    SECTIONS: a labelled divider ('—  Crypto  —') and the rows under it collapse
    into one 'Crypto ▸' row; resting on it (or clicking it, → / Return) opens a
    second list of that section's rows beside it, to the right or — when that
    would cross the monitor's edge — to the left, always kept inside the monitor
    on every side. A sub-divider ('–  By type  –') inside a section nests the
    same way one level deeper (a third list). Plain dash dividers stay as
    separators.

    The popup is built and positioned BEFORE it is mapped, and its auto-close only
    arms after it's shown, so it never closes the instant it opens."""
    global _pick_pop
    if _pick_pop is not None:
        try:
            _pick_pop.destroy()
        except Exception:
            pass
        _pick_pop = None
    items = list(items or [])
    if not items:
        return None
    dividers = set(divider_idxs)
    root = anchor.winfo_toplevel()
    top = tk.Toplevel(anchor, bg=C['btn'])
    _pick_pop = top
    top.withdraw()                       # build + position before mapping (no flash)
    top.overrideredirect(True)

    groups = _pick_sections(items, dividers)
    if groups is None:                   # flat: one row per item, as given
        rows = [('sep', i) if i in dividers else ('item', i)
                for i in range(len(items))
                if not (i in dividers and str(items[i]) in _MENU_END_MARKS)]
    else:
        rows = groups

    def _shown(i):
        text = str(labels[i]) if labels is not None and i < len(labels) \
            else str(items[i])
        if fixed_width and i not in dividers:
            text = fit_text(text, int(fixed_width) - 1)
        return text

    def _sec_label(label):
        if fixed_width:                  # room left for the ▸
            return fit_text(label, max(4, int(fixed_width) - 4))
        return label

    def _measure(rs):
        # Section rows are measured with room for their ▸.
        return [(_sec_label(r[1][0]) + '   ' + _PICK_SUB_ARROW)
                if r[0] == 'section' else _shown(r[1]) for r in rs]

    def _label_sections(l_b, rs, width):
        for k, r in enumerate(rs):
            if r[0] == 'section':
                l_b.delete(k)
                l_b.insert(k, _pick_section_text(_sec_label(r[1][0]), width))

    seps = {k for k, r in enumerate(rows) if r[0] == 'sep'}
    inner, lb, width = _pick_listbox(top, _measure(rows), seps, height, min_width,
                                     width_scale, fixed_width)
    _label_sections(lb, rows, width)
    if keep_scroll:
        lb.yview(getattr(anchor, '_pick_top', 0))

    # The open sub-levels, outermost first: level d+1 is levels[d], opened from
    # row levels[d]['k'] of level d (level 0 = the menu itself).
    levels = []
    job = [None]
    out_id = [None]
    leave_after = [None]
    armed = [False]                      # auto-close only after it's shown + settled

    def lb_of(d):
        return lb if d == 0 else levels[d - 1]['lb']

    def rows_of(d):
        return rows if d == 0 else levels[d - 1]['rows']

    def cancel_job():
        if job[0] is not None:
            try:
                root.after_cancel(job[0])
            except Exception:
                pass
            job[0] = None

    def close_from(d):
        """Close every sub-level at depth >= d (d >= 1)."""
        cancel_job()
        while len(levels) >= max(1, d):
            lv = levels.pop()
            try:
                lv['top'].destroy()
            except Exception:
                pass

    def close():
        global _pick_pop
        if _pick_pop is top:
            _pick_pop = None
        close_from(1)
        _cancel_leave()
        if out_id[0] is not None:
            try:
                root.unbind('<Button-1>', out_id[0])
            except Exception:
                pass
            out_id[0] = None
        try:
            top.destroy()
        except Exception:
            pass

    def pick_item(i, from_sub=None):
        if keep_scroll:
            anchor._pick_top = lb.nearest(0)
        close()
        # A menu that reopens itself DURING on_pick (a multi-select tick) gets
        # its submenus back; any later open starts with every section closed.
        anchor._pick_sub = from_sub
        try:
            on_pick(items[i])
        finally:
            anchor._pick_sub = None

    # ── auto-close when the pointer leaves EVERY level ──
    def _cancel_leave(_e=None):
        if leave_after[0] is not None:
            try:
                root.after_cancel(leave_after[0])
            except Exception:
                pass
            leave_after[0] = None

    def _sched_leave(_e=None):
        if not armed[0]:
            return
        _cancel_leave()
        try:
            leave_after[0] = root.after(200, close)
        except Exception:
            pass

    def _arm_leave(*ws):
        for w in ws:
            w.bind('<Enter>', _cancel_leave, add='+')
            w.bind('<Leave>', _sched_leave, add='+')

    def _sched(fn):
        cancel_job()
        try:
            job[0] = root.after(_PICK_SUB_DELAY, fn)
        except Exception:
            job[0] = None

    def _keep_parents_lit(d):
        """Each ancestor level keeps the section row its child opened from lit."""
        for a in range(min(d, len(levels))):
            plb = lb_of(a)
            plb.selection_clear(0, 'end')
            plb.selection_set(levels[a]['k'])

    def _focus_level(d):
        if d < 1 or d > len(levels):
            return
        slb = levels[d - 1]['lb']
        slb.focus_set()
        if not slb.curselection():
            slb.selection_set(0)
            slb.activate(0)

    # ── a sub-level: the section at row k of level d, opened as level d+1 ──
    def open_sub(d, k, focus=False):
        cancel_job()
        if len(levels) > d and levels[d]['k'] == k:
            close_from(d + 2)
            if focus:
                _focus_level(d + 1)
            return
        close_from(d + 1)
        label, srows = rows_of(d)[k][1]
        parent = top if d == 0 else levels[d - 1]['top']
        plb = lb_of(d)
        st = tk.Toplevel(parent, bg=C['btn'])
        st.withdraw()
        st.overrideredirect(True)
        sinner, slb, swidth = _pick_listbox(st, _measure(srows), (), height, 0,
                                            width_scale, fixed_width)
        _label_sections(slb, srows, swidth)
        levels.append({'top': st, 'lb': slb, 'rows': srows, 'k': k,
                       'label': label})
        depth = d + 1
        slb.bind('<Motion>', lambda e: _hover(depth, e))
        slb.bind('<ButtonRelease-1>', lambda _e: choose(depth))
        slb.bind('<Return>', lambda _e: choose(depth))
        slb.bind('<Right>', lambda _e: _right(depth))

        def s_back(_e=None):
            close_from(depth)
            lb_of(depth - 1).focus_set()
            return 'break'
        slb.bind('<Escape>', s_back)
        slb.bind('<Left>', s_back)
        _arm_leave(st, sinner, slb)

        # Beside the section row: right of its menu if it fits on this monitor,
        # else left of it; then kept inside the monitor's four edges.
        try:
            parent.update_idletasks()
            st.update_idletasks()
            bb = plb.bbox(k) or (0, 0, 0, 0)
            ry = plb.winfo_rooty() + bb[1]
            px, pw = parent.winfo_rootx(), parent.winfo_width()
            mx, my, mw, mh = monitor_at(anchor, px, ry, pw, max(1, bb[3]))
            m = 2
            left, top_edge = mx + m, my + m
            right, bottom = mx + mw - m, my + mh - m
            _pick_fit_rows(st, slb, len(srows), bottom - top_edge)
            w, h = st.winfo_reqwidth(), st.winfo_reqheight()
            if px + pw + w <= right:
                x = px + pw
            elif px - w >= left:
                x = px - w
            else:                               # neither fits: the roomier side
                x = px + pw if right - (px + pw) >= px - left else px - w
            y = ry - 2                          # first row level with the section
            x = max(left, min(x, right - w))
            y = max(top_edge, min(y, bottom - h))
            st.geometry('+%d+%d' % (x, y))
            st.deiconify()
            st.lift()
        except tk.TclError:
            return
        if focus:
            _focus_level(depth)

    # ── every level: hover / choose / → ──
    def _hover(d, e):
        L, R = lb_of(d), rows_of(d)
        j = L.nearest(e.y)
        L.selection_clear(0, 'end')
        _keep_parents_lit(d)
        if j < 0 or R[j][0] == 'sep':
            return
        L.selection_set(j)
        L.activate(j)
        if R[j][0] == 'section':
            if not (len(levels) > d and levels[d]['k'] == j):
                _sched(lambda d=d, j=j: open_sub(d, j))
            else:                               # back on the open section
                cancel_job()
        elif len(levels) > d:
            _sched(lambda d=d: close_from(d + 1))
        else:
            cancel_job()

    def choose(d):
        L, R = lb_of(d), rows_of(d)
        sel = L.curselection()
        if not sel or R[sel[0]][0] == 'sep':
            return
        j = sel[0]
        if R[j][0] == 'section':
            open_sub(d, j, focus=True)
            return
        path = tuple((levels[a]['label'], levels[a]['lb'].nearest(0))
                     for a in range(d)) or None
        pick_item(R[j][1], from_sub=path)

    def _right(d):
        L, R = lb_of(d), rows_of(d)
        sel = L.curselection()
        if sel and R[sel[0]][0] == 'section':
            open_sub(d, sel[0], focus=True)
        return 'break'

    lb.bind('<Motion>', lambda e: _hover(0, e))
    lb.bind('<ButtonRelease-1>', lambda _e: choose(0))
    lb.bind('<Return>', lambda _e: choose(0))
    lb.bind('<Right>', lambda _e: _right(0))
    lb.bind('<Escape>', lambda _e: close())
    top.bind('<Escape>', lambda _e: close())
    _arm_leave(top, inner, lb)

    def _click_outside(e):
        if _pick_pop is None:
            return
        inside = False
        for w in [top] + [lv['top'] for lv in levels]:
            try:
                wx, wy = w.winfo_rootx(), w.winfo_rooty()
                if (wx <= e.x_root < wx + w.winfo_width()
                        and wy <= e.y_root < wy + w.winfo_height()):
                    inside = True
            except tk.TclError:
                pass
        if not inside:
            close()

    # Position THEN show — so it never appears at the wrong spot and fire spurious
    # crossing events. The menu prefers to open down-and-right (classic look), but
    # flips to the left and/or up near a monitor edge so it never clips off-screen.
    # Every limit comes from the monitor it opens on, never the whole desktop.
    top.update_idletasks()
    anchor.update_idletasks()
    ax, ay = anchor.winfo_rootx(), anchor.winfo_rooty()
    aw, ah = anchor.winfo_width(), anchor.winfo_height()
    if at is not None:
        mx, my, mw, mh = monitor_at(anchor, at[0], at[1])
    else:
        mx, my, mw, mh = monitor_at(anchor, ax, ay, aw, ah)
    margin = 2
    left, top_edge = mx + margin, my + margin
    right, bottom = mx + mw - margin, my + mh - margin
    _pick_fit_rows(top, lb, len(rows), bottom - top_edge)

    w, h = top.winfo_reqwidth(), top.winfo_reqheight()
    if at is not None:
        # Right-click: open at the cursor; flip to its left / above if that side
        # would clip.
        x, y = at
        if x + w > right:
            x -= w
        if y + h > bottom:
            y -= h
    else:
        # Button dropdown: left-aligned under the button (overhangs right) by
        # default; right-align to the button's right edge if it would clip the
        # right edge, and open upward (above the button) if dropping down clips
        # the bottom.
        x = ax + aw - w if ax + w > right else ax
        y = ay - h if ay + ah + h > bottom else ay + ah
    # Final clamp so a corner / oversized menu is still fully on-screen.
    x = max(left, min(x, right - w))
    y = max(top_edge, min(y, bottom - h))
    top.geometry('+%d+%d' % (x, y))
    top.deiconify()
    top.lift()
    lb.focus_set()
    out_id[0] = root.bind('<Button-1>', _click_outside, add='+')
    # Arm the leave/outside auto-close only after the popup is up, so the open
    # itself (or a cursor that's near but not yet over it) can't dismiss it.
    root.after(150, lambda: armed.__setitem__(0, True))
    # A multi-select that reopens itself after a tick inside a submenu: reopen
    # those submenus too, each at its scroll position, so ticking several in a
    # row works.
    path = getattr(anchor, '_pick_sub', None)
    if groups is not None and path:
        for d, (label, ytop) in enumerate(path):
            R = rows_of(d)
            k = next((k for k, r in enumerate(R)
                      if r[0] == 'section' and r[1][0] == label), None)
            if k is None:
                break
            L = lb_of(d)
            L.selection_clear(0, 'end')
            L.selection_set(k)
            L.see(k)
            open_sub(d, k)
            if len(levels) <= d:
                break
            levels[d]['lb'].yview(ytop)
        _keep_parents_lit(len(levels))
    return top


def _dd_btn_text(b, label):
    """The text for ANY dropdown button (styled_dropdown values + scroll_menu
    labels): `label` CENTERED in the button with the solid ▾ pinned to the far-right
    border. Centering is done with leading/trailing spaces measured in the button's
    font (the button stays anchor='w'); needs a fixed char width to centre."""
    try:
        w_chars = int(b.cget('width')) or 0
    except Exception:
        w_chars = 0
    if not w_chars:
        return '%s ▾' % label
    from tkinter import font as _tkfont
    try:
        f = _FastFont(b.cget('font'))     # the font it is drawn in
    except Exception:
        f = _FastFont(C['font'])
    sp = max(1, f.measure(' '))
    zero = max(1, f.measure('0'))                 # Tk's unit for `width`
    lab, tri = f.measure(label), f.measure('▾')
    if getattr(b, '_dd_fill', False):
        # Stretched to a pixel width by its container (dd_fill): centre in the
        # width it really has once laid out.
        try:
            px = b.winfo_width()
            inset = 2 * sum(int(b.cget(o)) for o in
                            ('bd', 'padx', 'highlightthickness'))
        except Exception:
            px, inset = 0, 0
        if px > 1 and px - inset >= lab + tri + 2 * sp:
            total = px - inset
            left = max(0, (total - lab) // 2)
            right = max(0, total - left - lab - tri)
            return ' ' * (left // sp) + label + ' ' * (right // sp) + '▾'
    # `width` counts '0' digits; a proportional or substituted font (Comic Neue,
    # a glyph from a fallback font, a high DPI) can make the label wider than
    # that. Grow the button to fit rather than clip it.
    need = -(-(lab + tri + 2 * sp) // zero)
    # Back to the asked-for width first (a scroll_menu remembers it), so a
    # dropdown grown for one style's wider font shrinks again in a narrower one.
    base = getattr(b, '_dd_chars', 0) or w_chars
    if max(base, need) != w_chars:
        w_chars = max(base, need)
        try:
            b.config(width=w_chars)
        except Exception:
            pass
    total = w_chars * zero
    left = max(0, (total - lab) // 2)               # centre the label …
    right = max(0, total - left - lab - tri)        # … ▾ flush to the right edge
    return ' ' * (left // sp) + label + ' ' * (right // sp) + '▾'


def sort_heading_width(tv, title, base):
    """Width (px) for a click-to-sort Treeview column titled `title`: at least
    `base`, and enough for the title plus the widest sort mark (' ▼9', the
    arrow and the rank shown when several columns are ordered) in the
    heading font the active style really uses — so the mark never clips."""
    from tkinter import font as _tkfont
    try:
        fn = ttk.Style(tv).lookup('Treeview.Heading', 'font') or 'TkHeadingFont'
        f = _tkfont.Font(root=tv, font=fn)
        return max(base, f.measure(title + ' ▼9') + 14)   # + heading padding
    except tk.TclError:
        return base


def dd_width_px(label, chars, font):
    """Text-area width (px) a dropdown button sized `chars` '0' digits takes for
    `label` in `font` — grown to fit the label, exactly like _dd_btn_text. Lets
    a layout work out a dropdown's width in ANOTHER style's font."""
    from tkinter import font as _tkfont
    f = _FastFont(font)
    sp, zero = max(1, f.measure(' ')), max(1, f.measure('0'))
    need = -(-(f.measure(label) + f.measure('▾') + 2 * sp) // zero)
    return max(chars, need) * zero


def dd_fill(b):
    """Let dropdown `b` (packed fill='both' in its own holder frame, whose
    pixel size the layout sets) re-centre its label and ▾ whenever it is
    resized. Returns `b`."""
    b._dd_inset = b.winfo_reqwidth() - dd_width_px(
        b._dd_label, b._dd_chars, b.cget('font'))     # Tk's padding (see gui)
    b._dd_fill = True
    b.bind('<Configure>',
           lambda _e=None: _menu_btn_settext(b, b._dd_label), add='+')
    return b


def _dd_settext(b, v):
    """Set a styled_dropdown button's text — centered value, ▾ at the right border.
    A button with a `_dd_short` callable shows `_dd_short(v)` instead (e.g. a long
    name cut to the button's width); the var still holds the full value."""
    short = getattr(b, '_dd_short', None)
    b.config(text=_dd_btn_text(b, short(v) if short else v))


def fit_dropdown_to_options(b):
    """Pin a styled_dropdown's width to its WIDEST option, measured in the button's
    own font, so picking a longer value never resizes the button (the width stays at
    the biggest option whatever is selected). Robust across themes/fonts, where a
    static char count would be too small and the longest value would grow the button.
    Returns `b`."""
    from tkinter import font as _tkfont
    try:
        f = _FastFont(b.cget('font'))
    except Exception:
        f = _FastFont(C['font'])
    sp, zero, tri = max(1, f.measure(' ')), max(1, f.measure('0')), f.measure('▾')
    need = max((-(-(f.measure(o) + tri + 2 * sp) // zero)
                for o in getattr(b, '_dd_options', ()) if o not in
                getattr(b, '_dd_dividers', set())), default=0)
    w = max(int(b.cget('width') or 0), need)
    b.config(width=w)
    b._dd_chars = w            # the remembered base, so it never shrinks below w
    _dd_settext(b, b._dd_var.get())
    return b


def _apply_tri(b):
    """(Re)pin the solid ▾ to the far-right edge of button `b`, with `b._tri_label`
    left-aligned — using the button's CURRENT pixel width (so it works for both
    fixed-width and fill='x' buttons, e.g. the Wizard's dropdowns)."""
    from tkinter import font as _tkfont
    lbl = getattr(b, '_tri_label', '')
    try:
        px = b.winfo_width()
    except tk.TclError:
        return
    if px <= 1:                       # not laid out yet — minimal text, re-pinned later
        b.config(text='%s ▾' % lbl)
        return
    f = _FastFont(b.cget('font'))
    try:
        padx = int(b.cget('padx'))
    except Exception:
        padx = 6
    avail = px - 2 * padx - 4
    sp = max(1, f.measure(' '))
    need = f.measure(lbl) + f.measure('▾') + sp
    if need > avail:
        # Too narrow for its label in this font: ask for enough width (in '0'
        # digits, Tk's unit) so the layout gives it room instead of clipping.
        want = -(-need // max(1, f.measure('0')))
        try:
            if int(b.cget('width') or 0) < want:
                b.config(width=want)
        except Exception:
            pass
    pad = max(1, (avail - f.measure(lbl) - f.measure('▾')) // sp)
    new = lbl + ' ' * pad + '▾'
    if b.cget('text') != new:
        b.config(text=new)


def pin_tri(b, label):
    """Show `label` on button `b` with the solid ▾ pinned to its far-right edge;
    re-pins automatically on resize."""
    b._tri_label = label
    if not getattr(b, '_tri_bound', False):
        b._tri_bound = True
        b.bind('<Configure>', lambda _e: _apply_tri(b), add='+')
    _apply_tri(b)


def fill_dropdown(b, options):
    """(Re)populate a styled_dropdown's options; keeps the var's current value if
    still valid else picks the first selectable (non-divider) one, and refreshes
    the button text."""
    b._dd_options = list(options)
    divs = getattr(b, '_dd_dividers', set())
    cur = b._dd_var.get()
    if cur not in b._dd_options or cur in divs:
        cur = next((o for o in b._dd_options if o not in divs), '')
        b._dd_var.set(cur)
    _dd_settext(b, cur)


def styled_dropdown(parent, var, options, command=None, width=None, dividers=(),
                    height=12):
    """A value dropdown bound to StringVar `var`, rendered as a `Btn` (value left, ▾
    at the right border) that opens the Wizard-style `scroll_pick` popup on click —
    so every dropdown in the app shares one look + animation. `command(value)` fires
    on pick. `width` is in characters (size it to the longest label so nothing
    crops). `dividers` lists option strings that are non-selectable group separators
    (e.g. `divider('…')` rows). `height` is how many rows show before the list
    scrolls. Repopulate via fill_dropdown()."""
    b = Btn(parent, text='', anchor='w', font=C['font'])
    if width:
        b.config(width=width)
    b._dd_var, b._dd_command, b._dd_options = var, command, list(options)
    b._dd_dividers = set(dividers)

    # Keep the button's shown value synced to the var even when it is set
    # PROGRAMMATICALLY (e.g. Encode/Decode's Detect selecting the matched coding),
    # not only on a user pick — the trace just repaints the text, never fires the
    # command, so detection/host logic stays in charge of side effects.
    def _sync_text(*_a):
        try:
            if b.winfo_exists():
                _dd_settext(b, var.get())
        except tk.TclError:
            pass
    try:
        var.trace_add('write', _sync_text)
    except AttributeError:
        var.trace('w', _sync_text)

    def _pick(v):
        if v in b._dd_dividers:          # separators aren't selectable values
            return
        b._dd_var.set(v)
        _dd_settext(b, v)
        if b._dd_command:
            b._dd_command(v)
    # Optional per button: `_dd_label(value)` = the text a row shows (the value
    # itself is what is picked), `_dd_fixed = True` = the list is exactly as wide
    # as the button, long rows cut.
    def _open():
        label = getattr(b, '_dd_label', None)
        scroll_pick(
            b, b._dd_options, _pick, height=height,
            min_width=int(b.cget('width') or 0),
            divider_idxs=[i for i, o in enumerate(b._dd_options)
                          if o in b._dd_dividers],
            labels=[o if o in b._dd_dividers else label(o)
                    for o in b._dd_options] if label else None,
            fixed_width=int(b.cget('width') or 0)
            if getattr(b, '_dd_fixed', False) else None)
    b.config(command=_open)
    fill_dropdown(b, options)
    return b


def _menu_btn_settext(b, label):
    """Set a scroll_menu button's STATIC text — centered label, ▾ at the right
    border (shares `_dd_btn_text` with every value dropdown so all match)."""
    b.config(text=_dd_btn_text(b, label))


def divider(label=''):
    """A non-clickable group separator row for a scroll_menu — the same em-dash
    style as the Scan Settings dropdown ('—  Label  —', or a plain dash line). Use as an
    item: `(divider('Crypto'), None)`. Rows with a `None` command are dividers."""
    return ('—  %s  —' % label) if label else '——————————————'


def subdivider(label):
    """A nested section header INSIDE a divider('…') section ('–  Label  –'):
    the rows under it, up to the next sub-divider or divider, open as a third
    menu level from a 'Label ▸' row of that section."""
    return '–  %s  –' % label


def mark_rows(options, is_on, on_pick, on='☑', off='☐'):
    """Build `(label, command)` rows for a scroll_menu where each option carries a
    selection mark — `☑`/`☐` for radios/checkboxes, or pass `on='●', off='○'`.
    `options` is an iterable of `(value, label)`; `is_on(value)` decides the mark;
    choosing a row calls `on_pick(value)` (which typically updates state and
    reopens the menu so the marks refresh)."""
    return [('%s %s' % (on if is_on(v) else off, lbl),
             (lambda v=v: on_pick(v)))
            for v, lbl in options]


def apply_column_visibility(tree, columns, hidden):
    """Set a Treeview's `displaycolumns` to the non-hidden `columns`, keeping the
    original order; at least the first column always stays shown."""
    disp = [c for c, _l in columns if c not in hidden] or [columns[0][0]]
    try:
        tree.configure(displaycolumns=disp)
    except Exception:
        pass


def column_menu_rows(tree, columns, hidden, reopen=None):
    """A **View ▸ Columns ▸** submenu: one ☑/☐ checkbox per column (ticked =
    shown). `tree` is a ttk.Treeview with `columns` = [(col_id, heading), …] in
    display order; `hidden` is a mutable set of hidden col_ids the caller keeps.
    Toggling a column shows / hides it via the tree's `displaycolumns` (never
    hiding the last visible one) and calls `reopen` so the reopened menu shows the
    refreshed mark. Returns the rows — a 'Columns' sub-divider then the checkboxes
    — to splice into a View section."""
    def _toggle(cid):
        if cid in hidden:
            hidden.discard(cid)
        elif sum(1 for c, _l in columns if c not in hidden) > 1:
            hidden.add(cid)
        else:
            return                      # keep at least one column visible
        apply_column_visibility(tree, columns, hidden)
        if reopen:
            reopen()
    return [(subdivider('Columns'), None)] + mark_rows(
        [(c, l) for c, l in columns], lambda c: c not in hidden, _toggle)


def http_msg_sizes(raw):
    """(header-section bytes, body bytes) of a raw HTTP message text, measured as
    UTF-8 — how the size columns and the Node Inspector overview split header vs
    body. The header section is the request/status line + headers (before the
    blank line); either part is 0 when absent."""
    head, body = split_req_body(raw or '')
    enc = lambda s: len((s or '').encode('utf-8', 'replace'))
    return enc(head), enc(body)


def clipboard_items(widget, header=True):
    """The Copy / Paste rows for a text box's right-click / Options ▾ menu, under a
    '— Clipboard —' section header (pass header=False to fold the rows in bare,
    with no header). On a read-only box Paste stays clickable and warns. Returns
    [] when `widget` is None."""
    if widget is None:
        return []
    rows = []
    if header:
        rows.append((divider('Clipboard'), None))
    rows.append(('Copy', lambda: clip_copy(widget)))
    if getattr(widget, '_readonly', False):
        rows.append(('Paste', lambda: warn_unavailable(
            widget, 'Paste', 'This box is read-only, so nothing can be pasted '
            'into it.')))
    else:
        rows.append(('Paste', lambda: clip_paste(widget)))
    return rows


# ── One order for every Options ▾ menu: by type, then alphabetical ─────────
# Each Options ▾ builds its own mix of shared and unique sections; this puts
# every menu into ONE order, so a dropdown reads top to bottom like an index
# and a common section (Send, Compare, Save, View, …) sits in the same place in
# every menu. At every level (the menu, each section, each sub-section) the
# entries come in three groups, each sorted alphabetically:
#   1. plain options and sections / sub-sections (the '—  …  —' dividers and
#      '–  …  –' sub-dividers), interleaved by name,
#   2. checkboxes (☑ / ☐ rows),
#   3. radio buttons (● / ○ rows).
# It only reorders: no row is added or removed. The ☑/☐/●/○ mark and the
# dashes of a divider are ignored for sorting, and case is folded. Two sections
# with the same name (e.g. the toolkit's Save + a dialog's Save) merge under
# one divider. A section left with a single row loses its divider: the row
# takes the section's place as a row of that row's type. A row that follows a
# section is preceded by an invisible MENU_END_SECTION (MENU_END_SUBSECTION one
# level down) marker, which ends the section above it.
OPTIONS_FLAT_SECTIONS = ()     # sections whose rows always sit at the top level
_OPT_MARKS = ('☑ ', '☐ ', '● ', '○ ')


def _opt_section_name(text):
    """'Save' for a divider row '—  Save  —' ('' for a plain dash line)."""
    return text.strip('— ').strip()


def _opt_row_key(text):
    for m in _OPT_MARKS:
        if text.startswith(m):
            return text[len(m):]
    return text


def _opt_sort_key(text):
    """Alphabetical sort key for a row or divider label: the ☑/☐/●/○ mark and
    the em/en-dashes and padding of a divider are stripped and case is folded,
    so 'View', '—  View  —' and '☑ view' all sort where the eye expects."""
    return _opt_row_key(text).strip('—– ').strip().lower()


def _opt_row_kind(text):
    """0 for a plain option or a section, 1 for a checkbox (☑/☐), 2 for a radio
    button (●/○) — the type groups of an Options ▾ level, in order."""
    if text.startswith(('☑ ', '☐ ')):
        return 1
    if text.startswith(('● ', '○ ')):
        return 2
    return 0


def _opt_sort_block(items, lead):
    """Sort one menu level: plain options and sections first, then checkboxes,
    then radio buttons, each group alphabetical. `lead` is the divider
    lead-char for this level — '—' (em-dash) for top-level sections, '–'
    (en-dash) for the sub-dividers inside a section, None below that (rows
    only). Each section's rows are sorted the same way one level down.
    Same-named sections merge under the first divider seen; a section with one
    row — or one named in OPTIONS_FLAT_SECTIONS — is flattened into that row."""
    head, sections, order = [], {}, []
    cur = None
    for text, cmd in items:
        if lead and cmd is None and text.startswith(lead):
            cur = _opt_sort_key(text)
            if cur not in sections:
                sections[cur] = [(text, cmd), []]
                order.append(cur)
            continue
        if cmd is None and text in _MENU_END_MARKS:
            continue                        # re-added below where needed
        (sections[cur][1] if cur is not None else head).append((text, cmd))
    # Entries: (kind, key, rows, is_section).
    entries = [(_opt_row_kind(t), _opt_sort_key(t), [(t, c)], False)
               for t, c in head]
    nxt = '–' if lead == '—' else None
    for n in order:
        div, rows = sections[n]
        has_sub = any(c is None for _t, c in rows)
        rows = _opt_sort_block(rows, nxt)
        flat = (lead == '—' and n in OPTIONS_FLAT_SECTIONS and not has_sub) or (
            len(rows) == 1 and rows[0][1] is not None)
        if flat:
            entries.extend((_opt_row_kind(t), _opt_sort_key(t), [(t, c)], False)
                           for t, c in rows)
        else:
            entries.append((0, n, [div] + rows, True))
    entries.sort(key=lambda e: (e[0], e[1]))
    end = MENU_END_SECTION if lead == '—' else MENU_END_SUBSECTION
    out, in_section = [], False
    for _kind, _key, rows, is_section in entries:
        if not is_section and in_section:
            out.append((end, None))         # back to this level, nothing drawn
        out.extend(rows)
        in_section = is_section
    return out


def standard_menu_order(items):
    """`items` (a scroll_menu `(text, command)` list) with, at every level, its
    plain options and sections first, then its checkboxes, then its radio
    buttons, each group alphabetical — see the note above for the exact rules
    (marks/dashes ignored, same-named sections merged, single-row sections
    flattened)."""
    return _opt_sort_block(list(items), '—')


class _MenuText(str):
    """A menu row's text as its own object, so the picked row is told apart from
    another row with the same label (see scroll_menu)."""


def scroll_menu(parent, label, items, width=None, keep_scroll=False):
    """A command dropdown with a STATIC '<label> ▾' button (▾ at the right border)
    that opens the Wizard-style `scroll_pick` popup on click — same look/animation as
    every other dropdown. `items` is a list of `(text, command)` (or a callable
    returning one, rebuilt each open); picking a row runs its command. Rows whose
    command is `None` (see `divider()`) are non-selectable group separators. Returns
    the `Btn`; `b.open_menu(x_root=None, y_root=None)` opens the popup. When opened
    by a right-click over a text box, Copy / Paste rows for that box are folded in
    at the top (same styled menu)."""
    b = Btn(parent, text='', anchor='w', font=C['font'])
    if width:
        b.config(width=width)
    b._dd_label, b._dd_chars = label, int(width or 0)   # see dd_width_px
    _menu_btn_settext(b, label)
    b._sm_items = items

    def open_menu(x=None, y=None):
        b._sm_at = (x, y)                    # where it last opened (reopen_menu)
        # Consume any pending right-click text box; only a right-click (x set)
        # folds its Copy / Paste rows in at the top.
        clip = clipboard_items(take_rc_clip_widget()) if x is not None else []
        if x is None:
            take_rc_clip_widget()            # clear any stale pending box
        its = list(b._sm_items() if callable(b._sm_items) else b._sm_items)
        if b._dd_label == 'Options':         # one order for every Options ▾
            its = standard_menu_order(its)
        its = clip + its
        if not its:
            return
        texts = [_MenuText(t) for t, _c in its]
        div_idxs = {i for i, (_t, c) in enumerate(its) if c is None}

        def pick(v):
            # By identity first: sub-sections may hold rows with equal labels.
            i = next((k for k, t in enumerate(texts) if t is v), None)
            if i is None:
                i = texts.index(v)
            c = its[i][1]
            if c:
                c()
        # Command menus are bounded — show every row (incl. all Filter toggles)
        # without scrolling; cap so a very long host list still fits on-screen.
        scroll_pick(b, texts, pick, height=min(len(texts), 30),
                    min_width=int(b.cget('width') or 0),
                    at=((x, y) if x is not None else None),
                    divider_idxs=div_idxs, keep_scroll=keep_scroll)
    b.config(command=open_menu)
    b.open_menu = open_menu
    # Reopen where it last opened (under the button, or at the right-click
    # point) — a toggle row reopening its own menu so several can be ticked.
    b.reopen_menu = lambda: b.open_menu(*getattr(b, '_sm_at', (None, None)))
    return b


# ── Encode / Decode of a highlighted selection ──────────────────────────────
# Every coding is one row: (key, menu-label, direction). `direction` is 'both' for
# a symmetric coding that round-trips through the Encode/Decode toggle, 'decode' for
# a decode-only *analyzer* (JWT / Flask cookie / Unix time — you can't
# re-mint these without a server secret, the Sign/Crack dialogs' job), or 'encode'
# for an encode-only coding. The Coding dropdown groups the rows by direction and
# the Direction checkboxes are gated to what the selected coding supports.
_CODEC_KINDS = (
    ('base64',    'Base64',           'both'),
    ('base64url', 'Base64 URL-safe',  'both'),
    ('base32',    'Base32',           'both'),
    ('base58',    'Base58',           'both'),
    ('base62',    'Base62',           'both'),
    ('base85',    'Base85 / Ascii85', 'both'),
    ('hex',       'Hexadecimal',      'both'),
    ('hexprefix', 'Hexadecimal (\\x prefixed)', 'both'),
    ('url',       'URL',              'both'),
    ('urlall',    'URL (all bytes, %XX)', 'both'),
    ('octal',     'Octal',            'both'),
    ('html',      'HTML entities',    'both'),
    ('htmlnum',   'HTML entities (&#nnn;)', 'both'),
    ('unicode',   'Unicode escape',   'both'),
    ('backslash', 'Backslash escape (quotes)', 'both'),
    ('uniescape', 'Unicode escape (special chars)', 'both'),
    ('ascii',     'ASCII (char codes)', 'both'),
    ('qp',        'Quoted-printable', 'both'),
    ('gzip',      'gzip',             'both'),
    ('zlib',      'zlib',             'both'),
    ('deflate',   'Raw deflate',      'both'),
    ('rot13',     'ROT13',            'both'),
    ('caesar',    'Caesar / ROT-N',   'both'),
    ('xor',       'XOR (key)',        'both'),
    ('json',      'JSON (pretty)',    'both'),
    ('jwt',       'JWT',              'decode'),
    ('flask',     'Flask cookie',     'decode'),
    ('timestamp', 'Unix timestamp',   'decode'),
)
# Section order for the Coding dropdown — only non-empty groups are shown.
_CODEC_SECTIONS = (('both', 'Encode / Decode'),
                   ('encode', 'Encode only'),
                   ('decode', 'Decode only'))
_CODEC_DIR = {k: d for k, _l, d in _CODEC_KINDS}
# Codings that take a parameter — the Encode/Decode dialog shows ONE text line
# under the Coding dropdown (enabled only when such a coding is picked), labelled
# from here. `kind -> (field label, tooltip)`.
_CODEC_PARAMS = {
    'xor': ('XOR key:',
            'Key to XOR with (repeated over the input): a number (8 or 0x1f), '
            'several numbers (8 2 255 or 0x08,0x02), a hex-byte key '
            '(ED 07 F0 A7 F1 or deadbeef), or text (secret).'),
    'caesar': ('Shift (N):',
               'Caesar / ROT-N letter shift, a whole number (e.g. 3, 13, -5); '
               'ROT-N of 13 equals ROT13. Only A–Z / a–z move.'),
}
# Chars NOT escaped by the 'uniescape' coding (ASCII letters, digits, space) —
# everything else becomes \uXXXX.
_UNIESC_SAFE = frozenset(
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ')
# Bitcoin Base58 alphabet (no 0 O I l).
_B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


# Base62 alphabet, in the common 0-9 A-Z a-z order.
_B62_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def _basen_encode(data, alphabet):
    """Big-integer base-N (Base58 / Base62); each leading zero byte becomes one
    leading zero digit, so it round-trips."""
    n = int.from_bytes(data, 'big')
    out = ''
    while n:
        n, r = divmod(n, len(alphabet))
        out = alphabet[r] + out
    pad = len(data) - len(data.lstrip(b'\x00'))
    return alphabet[0] * pad + out


def _basen_decode(text, alphabet):
    s = re.sub(r'\s', '', text)
    n = 0
    for ch in s:
        n = n * len(alphabet) + alphabet.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b''
    pad = len(s) - len(s.lstrip(alphabet[0]))
    return b'\x00' * pad + body


def _codec_pretty_cookie(text):
    """Decode a Flask / itsdangerous signed cookie `payload.timestamp.signature`
    (payload zlib-compressed when prefixed with '.'). Read-only: the HMAC signature
    is shown but NOT verified — forging/cracking it needs the server SECRET_KEY,
    which is the Sign / Crack dialogs' job. Returns a human-readable breakdown."""
    import zlib
    raw = text.strip()
    compressed = raw.startswith('.')
    body = raw[1:] if compressed else raw
    parts = body.split('.')
    if len(parts) != 3:
        raise ValueError('not a 3-part <payload>.<timestamp>.<signature> cookie')
    b64 = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    payload = b64(parts[0])
    if compressed:
        payload = zlib.decompress(payload)
    try:
        payload_txt = json.dumps(json.loads(payload), indent=2, ensure_ascii=False)
    except Exception:
        payload_txt = payload.decode('utf-8', 'replace')
    ts = int.from_bytes(b64(parts[1]), 'big')
    when = datetime.utcfromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S UTC')
    sig = b64(parts[2]).hex()
    return ('payload:\n%s\n\nissued:    %s  (unix %d)\nsignature: %s'
            '\n           HMAC, unverified — needs SECRET_KEY to forge (see Sign/Crack)'
            % (payload_txt, when, ts, sig))


def _codec_pretty_jwt(text):
    """Decode a compact JWS/JWT `header.payload.signature` — header + payload shown
    pretty, signature as hex. Read-only: the signature is NOT verified (use the Sign
    dialog to mint/verify)."""
    parts = text.strip().split('.')
    if len(parts) < 2:
        raise ValueError('not a dotted header.payload JWT')
    b64 = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    out = []
    for name, seg in (('header', parts[0]), ('payload', parts[1])):
        d = b64(seg)
        try:
            out.append('%s:\n%s' % (name, json.dumps(json.loads(d), indent=2,
                                                     ensure_ascii=False)))
        except Exception:
            out.append('%s:\n%s' % (name, d.decode('utf-8', 'replace')))
    if len(parts) > 2 and parts[2]:
        out.append('signature:\n%s  (unverified)' % b64(parts[2]).hex())
    return '\n\n'.join(out)


def _codec_pretty_timestamp(text):
    """A Unix timestamp (seconds, ms, µs, ns or with a fractional part) → a UTC date."""
    s = text.strip()
    n = float(s)
    if n > 1e17:        # nanoseconds
        n /= 1e9
    elif n > 1e14:      # microseconds
        n /= 1e6
    elif n > 1e11:      # milliseconds
        n /= 1e3
    when = datetime.utcfromtimestamp(n)
    return when.strftime('%Y-%m-%d %H:%M:%S.%f UTC') + '\nlocal:  ' + \
        datetime.fromtimestamp(n).strftime('%Y-%m-%d %H:%M:%S')


def parse_xor_key(s):
    """Turn a user-typed XOR key into its repeating byte sequence:
      • several space/comma-separated numbers → one byte each ("8 2 255");
      • a single number 0–255 → one byte; a bigger one → its big-endian bytes
        ("0xdeadbeef" → de ad be ef);
      • a bare even-length hex blob (no 0x) → those bytes ("deadbeef", "de ad");
      • anything else → its UTF-8 text bytes ("secret").
    Returns a `bytes` (empty when `s` is blank)."""
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    if isinstance(s, int):
        s = str(s)
    s = (s or '').strip()
    if not s:
        return b''
    toks = re.split(r'[,\s]+', s)
    try:
        vals = [int(t, 0) for t in toks]          # decimal / 0x / 0o numbers
    except ValueError:
        vals = None
    if vals is not None:
        if len(vals) == 1:
            v = vals[0] & 0xFF if vals[0] < 0 else vals[0]
            length = max(1, (v.bit_length() + 7) // 8)
            return v.to_bytes(length, 'big')
        return bytes(v & 0xFF for v in vals)
    # Not numbers: a bare hex blob (contiguous, or space/comma-separated bytes).
    compact = re.sub(r'[,\s]+', '', s)
    if len(compact) >= 2 and len(compact) % 2 == 0 \
            and re.fullmatch(r'[0-9a-fA-F]+', compact):
        return bytes.fromhex(compact)
    return s.encode('utf-8', 'replace')           # a text key


def codec_xor(text, key):
    """XOR every byte of `text` with `key`, repeating the key over the input.
    `key` may be bytes, an int, or a user string (`parse_xor_key`). Symmetric —
    the same call encodes and decodes (with the same key)."""
    kb = key if isinstance(key, (bytes, bytearray)) else parse_xor_key(key)
    if not kb:
        return text
    return ''.join(chr(ord(c) ^ kb[i % len(kb)]) for i, c in enumerate(text))


def codec_caesar(text, shift, decode=False):
    """Caesar / ROT-N: rotate each ASCII letter by `shift` (decode rotates back).
    Non-letters pass through. ROT-N with shift 13 is ROT13."""
    n = (-shift if decode else shift) % 26
    out = []
    for c in text:
        if 'a' <= c <= 'z':
            out.append(chr((ord(c) - 97 + n) % 26 + 97))
        elif 'A' <= c <= 'Z':
            out.append(chr((ord(c) - 65 + n) % 26 + 65))
        else:
            out.append(c)
    return ''.join(out)


def codec_encode(text, kind):
    """Encode `text` (whole string) per `kind`. Binary codings (compression) use
    latin-1 for the byte side so they round-trip with `codec_decode`. `xor` is
    handled by the dialog (it needs a key), not here."""
    data = text.encode('utf-8', 'replace')
    if kind == 'base64':
        return base64.b64encode(data).decode('ascii')
    if kind == 'base64url':
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')
    if kind == 'base32':
        return base64.b32encode(data).decode('ascii')
    if kind == 'md5':
        # One digest per input line (one entry per line); blank lines stay blank.
        return '\n'.join(
            hashlib.md5(ln.encode('utf-8', 'replace')).hexdigest() if ln else ''
            for ln in text.split('\n'))
    if kind == 'base58':
        return _basen_encode(data, _B58_ALPHABET)
    if kind == 'base62':
        return _basen_encode(data, _B62_ALPHABET)
    if kind == 'base85':
        return base64.a85encode(data).decode('ascii')
    if kind == 'hex':
        return data.hex()
    if kind == 'hexprefix':
        return ''.join('\\x%02x' % b for b in data)
    if kind == 'url':
        return quote(text, safe='')
    if kind == 'urlall':
        # Percent-encode EVERY byte (not just unsafe ones) — the classic
        # encode-all form, e.g. for filter/WAF bypass.
        return ''.join('%%%02X' % b for b in data)
    if kind == 'octal':
        return ''.join('\\%03o' % b for b in data)
    if kind == 'html':
        return _html.escape(text, quote=True)
    if kind == 'htmlnum':
        # Numeric character reference for every char (&#nn; decimal form).
        return ''.join('&#%d;' % ord(c) for c in text)
    if kind == 'unicode':
        return ''.join(c if 32 <= ord(c) < 127 else
                       ('\\u%04x' % ord(c) if ord(c) > 0xFF else '\\x%02x' % ord(c))
                       for c in text)
    if kind == 'backslash':
        # Backslash-escape the string-breaking chars so a value can be embedded
        # inside a quoted string (e.g. a JSON object placed in a JSON string for
        # the NoSQL `password: "{\"$ne\":\"x\"}"` trick). `$` is left ALONE so
        # operators like $ne survive.
        return ''.join('\\' + c if c in '\\"\'`' else c for c in text)
    if kind == 'uniescape':
        # \uXXXX-escape only the "special" chars (anything that isn't an ASCII
        # letter/digit/space) — for filter/WAF bypass of $ ' " ( ) < > & … while
        # leaving ordinary text readable.
        return ''.join(c if c in _UNIESC_SAFE else
                       ('\\U%08x' % ord(c) if ord(c) > 0xFFFF else '\\u%04x' % ord(c))
                       for c in text)
    if kind == 'ascii':
        # Each character as its decimal code point, space-separated (e.g. 'AB'→'65 66').
        return ' '.join(str(ord(c)) for c in text)
    if kind == 'qp':
        import quopri
        return quopri.encodestring(data).decode('ascii')
    if kind in ('gzip', 'zlib', 'deflate'):
        import zlib
        if kind == 'gzip':
            import gzip as _gz
            out = _gz.compress(data)
        else:
            out = zlib.compress(data, 9)
            if kind == 'deflate':
                out = out[2:-4]          # strip zlib header + adler-32 trailer
        return out.decode('latin-1')
    if kind == 'rot13':
        import codecs
        return codecs.encode(text, 'rot13')
    if kind == 'json':
        return json.dumps(json.loads(text), separators=(',', ':'),
                          ensure_ascii=False)
    return text


def codec_decode(text, kind):
    """Decode `text` per `kind`, tolerant of common formats. Returns an error note
    (not a raise) when the input isn't valid for the chosen coding."""
    try:
        if kind == 'base64':
            s = re.sub(r'\s', '', text)
            s += '=' * ((4 - len(s) % 4) % 4)
            return base64.b64decode(s).decode('utf-8', 'replace')
        if kind == 'base64url':
            s = re.sub(r'\s', '', text)
            s += '=' * (-len(s) % 4)
            return base64.urlsafe_b64decode(s).decode('utf-8', 'replace')
        if kind == 'base32':
            s = re.sub(r'\s', '', text).upper()
            s += '=' * (-len(s) % 8)
            return base64.b32decode(s).decode('utf-8', 'replace')
        if kind == 'base58':
            return _basen_decode(text, _B58_ALPHABET).decode('utf-8', 'replace')
        if kind == 'base62':
            return _basen_decode(text, _B62_ALPHABET).decode('utf-8', 'replace')
        if kind == 'base85':
            return base64.a85decode(re.sub(r'\s', '', text)).decode('utf-8', 'replace')
        if kind in ('hex', 'hexprefix'):
            h = re.sub(r'(?i)0x|\\x|%|\s|:', '', text)
            return bytes.fromhex(h).decode('utf-8', 'replace')
        if kind in ('url', 'urlall'):
            return unquote(text)
        if kind == 'octal':
            nums = re.findall(r'[0-7]{1,3}', text.replace('\\', ' '))
            return bytes(int(n, 8) & 0xFF for n in nums).decode('utf-8', 'replace')
        if kind in ('html', 'htmlnum'):
            return _html.unescape(text)
        if kind in ('unicode', 'uniescape'):
            return text.encode('latin-1', 'backslashreplace').decode('unicode_escape')
        if kind == 'backslash':
            # Drop a backslash before any char it escaped (\" -> ", \\ -> \, …).
            return re.sub(r'\\(.)', r'\1', text)
        if kind == 'ascii':
            # Any run of digits is one code point; everything else is a separator.
            return ''.join(chr(int(n)) for n in re.findall(r'\d+', text))
        if kind == 'qp':
            import quopri
            return quopri.decodestring(text.encode()).decode('utf-8', 'replace')
        if kind in ('gzip', 'zlib', 'deflate'):
            import zlib
            raw = text.encode('latin-1', 'replace')
            if kind == 'gzip':
                import gzip as _gz
                return _gz.decompress(raw).decode('utf-8', 'replace')
            wbits = -15 if kind == 'deflate' else 15
            return zlib.decompress(raw, wbits).decode('utf-8', 'replace')
        if kind == 'rot13':
            import codecs
            return codecs.decode(text, 'rot13')
        if kind == 'json':
            return json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        if kind == 'jwt':
            return _codec_pretty_jwt(text)
        if kind == 'flask':
            return _codec_pretty_cookie(text)
        if kind == 'timestamp':
            return _codec_pretty_timestamp(text)
    except Exception as e:
        dbg_warn('codec decode failed', cat='helpers', kind=kind, err=e)
        return '[decode error: %s]' % e
    return text


# Hex-digest lengths (chars) of the common one-way hashes — used only to flag a bare
# hex string as "probably a hash" during Identify Encoding (not a decodable coding).
_HASH_HEX_LENS = frozenset({32, 40, 56, 64, 96, 128})


# Longest text Identify decodes to rank the base-N readings (Base58/62 decoding is
# quadratic), and the sample the Caesar / XOR guesses look at.
_DETECT_CAP = 4096
_GUESS_SAMPLE = 2000
# The most frequent English letter pairs — how the Caesar / XOR guesses tell text
# from noise (about half of the pairs in English, under a tenth in noise).
_EN_BIGRAMS = frozenset(
    'th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha '
    'as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur'.split())


def _english_pairs(text):
    """(letter pairs of `text` that are common in English, all its letter pairs)."""
    low = text.lower()
    pairs = [a + b for a, b in zip(low, low[1:])
             if 'a' <= a <= 'z' and 'a' <= b <= 'z']
    return sum(p in _EN_BIGRAMS for p in pairs), len(pairs)


def _english_gain(text, base_ratio):
    """How much more English `text` reads than its undecoded form (0 = not)."""
    hits, n = _english_pairs(text)
    if hits < 5 or hits / n < 0.4 or hits / n - base_ratio < 0.25:
        return 0
    # Five DIFFERENT pairs: one pair repeated (0000 → llll) isn't text.
    low = text.lower()
    if sum(b in low for b in _EN_BIGRAMS) < 5:
        return 0
    return hits / n


def _pair_ratio(text):
    hits, n = _english_pairs(text)
    return hits / n if n else 0


def _text_score(text):
    """How much `text` looks like real text: English letter pairs + few symbols."""
    return _pair_ratio(text) + sum(
        c.isalnum() or c in ' _' for c in text) / max(1, len(text))


def _guess_caesar(text):
    """The shift that turns `text` into English, or None."""
    s = text[:_GUESS_SAMPLE]
    base = _pair_ratio(s)
    best, n = max((_english_gain(codec_caesar(s, k, decode=True), base), k)
                  for k in range(1, 26))
    return n if best else None


def _guess_xor(text):
    """The SINGLE-byte key that turns `text` into English or a `name{...}` flag, or
    None. A longer key can't be told from noise, so it is never guessed."""
    s = text[:_GUESS_SAMPLE]
    if len(s) < 8 or any(ord(c) > 255 for c in s):
        return None
    flag = re.compile(r'[^A-Za-z0-9]{0,3}[A-Za-z0-9_]{2,15}\{[!-~]{4,}\}\W{0,3}').fullmatch
    base, was_flag = _pair_ratio(s), bool(flag(s))
    best, key = 0, None
    for k in range(1, 256):
        out = codec_xor(s, bytes([k]))
        if not all(' ' <= c <= '~' or c in '\t\r\n' for c in out):
            continue
        wordy = sum(c.isalnum() or c in ' _' for c in out) / len(out)
        if wordy < 0.85:
            continue
        score = _english_gain(out, base)
        if not was_flag and flag(out):
            score += wordy
        if score > best:
            best, key = score, k
    return key


def _detect_compressed(text):
    """The compression coding `text` (latin-1 bytes) really inflates as, or None."""
    import zlib
    try:
        raw = text.encode('latin-1')
    except UnicodeEncodeError:
        return None
    for kind, wbits, magic in (('gzip', 31, b'\x1f\x8b'), ('zlib', 15, b''),
                               ('deflate', -15, b'')):
        if len(raw) < 3 or not raw.startswith(magic):
            continue
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(raw, 1 << 20)      # bounded: may be a zip bomb
        except zlib.error:
            continue
        if not (d.eof or len(out) >= 1 << 20) or d.unused_data:
            continue
        # Raw deflate has no header or checksum: only trust a text result.
        if kind != 'deflate' or _is_readable(out.decode('utf-8', 'replace')):
            return kind
    return None


def _is_readable(text):
    return bool(text) and '\ufffd' not in text \
        and all(c.isprintable() or c in '\t\r\n' for c in text)


def codec_detect_whole(text):
    """Codings that only make sense for the whole input, not line by line:
    compressed bytes, pretty-printed JSON, XOR output (which may hold newlines)."""
    kind = _detect_compressed(text)
    if kind:
        return [(kind, None)]
    s = text.strip()
    if '\n' in s and s[:1] in '{[':
        try:
            json.loads(s)
            return [('json', None)]
        except Exception:
            pass
    if re.search(r'[\x00-\x08\n\x0b\x0c\x0e-\x1f\x7f]', text):
        key = _guess_xor(text)
        if key is None:
            key = _guess_xor(text.strip('\r\n'))     # a pasted trailing newline
        if key is not None:
            return [('xor', str(key))]
    return []


def codec_candidates(text):
    """Every coding `text` can be, best first, as (key, parameter) — the parameter is
    the guessed Caesar shift / XOR key, else None. Nothing that fails to decode is
    offered. Codings that share a decoder are told apart by form (fully %XX text is
    'urlall', otherwise 'url'). The special key 'hash' (a bare hex digest of a known
    length) is always last: a "probably a hash" verdict, not a decodable coding."""
    kind = _detect_compressed(text or '')
    if kind:
        return [(kind, None)]
    s = (text or '').strip()
    if not s:
        return []
    hits = []
    body = s[1:] if s.startswith('.') else s
    parts = body.split('.')
    # Structured tokens: 3 dotted base64url parts. JWT if part 0 decodes to a JSON
    # object carrying "alg"; otherwise a Flask/itsdangerous cookie.
    if len(parts) == 3 and all(re.fullmatch(r'[A-Za-z0-9_-]+', p) for p in parts):
        def _j(seg):
            try:
                return json.loads(base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4)))
            except Exception:
                return None
        head = _j(parts[0])
        if not s.startswith('.') and isinstance(head, dict) and 'alg' in head:
            hits.append('jwt')
        else:
            hits.append('flask')
    if re.fullmatch(r'\d{9,19}(\.\d+)?', s):
        hits.append('timestamp')
    if re.fullmatch(r'(%[0-9A-Fa-f]{2})+', s):
        hits.append('urlall')
    elif re.search(r'%[0-9A-Fa-f]{2}', s):
        hits.append('url')
    if re.fullmatch(r'(&#\d+;\s*)+', s):
        hits.append('htmlnum')
    elif re.search(r'&(#\d+|#[xX][0-9A-Fa-f]+|[a-zA-Z]{2,}\d*);', s):
        hits.append('html')
    if re.fullmatch(r'(\\x[0-9A-Fa-f]{2}\s*)+', s):
        hits.append('hexprefix')
    esc = r'\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}'
    if re.search(esc + r'|\\x[0-9A-Fa-f]{2}', s):
        # Every special character escaped → the 'special chars' coding's output.
        rest = re.sub(esc, '', s)
        hits.append('uniescape' if set(rest) <= _UNIESC_SAFE else 'unicode')
    if re.fullmatch(r'(\\[0-3]?[0-7]{1,2}\s*)+', s) or (
            re.fullmatch(r'[0-3]?[0-7]{2}(\s+[0-3]?[0-7]{2})+', s)
            and _is_readable(codec_decode(s, 'octal'))):
        hits.append('octal')
    if re.fullmatch(r'\d{1,7}([\s,;]+\d{1,7})+', s) \
            and _is_readable(codec_decode(s, 'ascii')):
        hits.append('ascii')
    if re.search(r'=[0-9A-F]{2}', s):
        hits.append('qp')
    if re.search(r'\\["\'`\\]', s):        # \" \' \` → backslash-escaped
        hits.append('backslash')
    if s[:1] in '{["':
        hits.append('json')
    structured = [h for h in hits if h != 'timestamp']

    # ── base-N family: an alphabet match; readable decodes are listed first ──
    compact = re.sub(r'\s', '', s)
    spaced = compact != s
    n = len(compact)
    bases = []
    if re.fullmatch(r'(0x)?[0-9A-Fa-f]+([\s:](0x)?[0-9A-Fa-f]+)*', s) and n >= 4 \
            and all(len(re.sub('^0x', '', t)) % 2 == 0 for t in re.split(r'[\s:]+', s)):
        bases.append('hex')
    if n >= 8:
        bare = compact.rstrip('=')
        if re.fullmatch(r'[A-Z2-7]+|[a-z2-7]+', bare) and len(bare) % 8 in (0, 2, 4, 5, 7):
            bases.append('base32')
        if re.fullmatch(r'[A-Za-z0-9_-]+', bare) and ('-' in bare or '_' in bare) \
                and len(bare) % 4 != 1:
            bases.append('base64url')
        # Accept UNPADDED Base64 too: a valid Base64 body is any length except
        # 1 (mod 4) — the decoder pads before decoding.
        if re.fullmatch(r'[A-Za-z0-9+/]+', bare) and len(bare) % 4 != 1:
            bases.append('base64')
        if set(compact) <= set(_B58_ALPHABET):
            bases.append('base58')
        if set(compact) <= set(_B62_ALPHABET):
            bases.append('base62')
        if re.fullmatch(r'[!-uz]+', compact):
            bases.append('base85')
    readable = [b for b in bases
                if n <= _DETECT_CAP and _is_readable(codec_decode(s, b))]
    for b in bases:
        # Words separated by spaces, and (for Base85's huge alphabet) any other
        # coding's output, match by accident: those need a readable decode.
        if b not in readable and b != 'hex' and (
                spaced or (b == 'base85' and structured)):
            continue
        if b not in readable:
            readable.append(b)
    hits += readable
    if n <= _DETECT_CAP:
        hits = [h for h in hits
                if not codec_decode(s, h).startswith('[decode error')]
    out = [(h, None) for h in dict.fromkeys(hits)]

    # ── keyed codings: offered only with a key that yields readable text ──
    #    (and never over another coding's own structure, which explains the text).
    shift = None if hits and (structured or 'timestamp' in hits) else _guess_caesar(s)
    xkey = None if hits and (structured or 'timestamp' in hits) else _guess_xor(s)
    if shift is not None and xkey is not None:
        # XORed text can half-decode as Caesar (and the reverse), but only one can
        # be right: keep the key whose result is the better text.
        c = _text_score(codec_caesar(s[:_GUESS_SAMPLE], shift, decode=True))
        x = _text_score(codec_xor(s[:_GUESS_SAMPLE], bytes([xkey])))
        if x > c:
            shift = None
        else:
            xkey = None
    if shift is not None:
        if shift == 13:
            out.append(('rot13', None))
        out.append(('caesar', str(shift)))
    if xkey is not None:
        out.append(('xor', str(xkey)))
    # A bare hex string of a known digest length is probably a one-way hash — the
    # LAST candidate, reachable by the ▼ arrow. The hash type isn't named here.
    if re.fullmatch(r'[0-9A-Fa-f]+', compact) and n in _HASH_HEX_LENS:
        out.append(('hash', None))
    return out


def codec_detect(text):
    """Just the coding keys of `codec_candidates`, best first."""
    return [k for k, _p in codec_candidates(text)]


class _CodecDialog(tk.Toplevel):
    """Encode / Decode workbench — no highlight required. Paste one entry per line
    into the Input box, pick a Direction (Encode/Decode) and Coding, and press the
    green **Encode/Decode** button to fill the Output box. **Identify Encoding**
    (same one-shot style as Crack's Identify Hash) reads each line and steps through
    every coding of every line with ▲/▼, showing a green ✓ / orange ? / red ✗ status.
    Decode-only codings (JWT / Flask cookie / Unix time) force Decode and grey the
    Encode checkbox out."""

    _KEY_OF = {lbl: k for k, lbl, _s in _CODEC_KINDS}
    _LBL_OF = {k: lbl for k, lbl, _s in _CODEC_KINDS}
    # Tk cuts text at a NUL, so binary output shows it as this picture, and the
    # binary codings read the picture back as NUL.
    _NUL = '\u2400'
    _BINARY_KINDS = ('gzip', 'zlib', 'deflate', 'xor')
    _GAP = 6          # the detect row's status→▲ and ▼→button gaps (equal)

    def __init__(self, parent, kind, decode=False, initial='', mode='both'):
        super().__init__(bg=C['bg'])
        # `mode`: 'both' is the legacy combined workbench (Direction checkboxes +
        # Identify). 'encode' / 'decode' are the split popups the Options ▾ Tools
        # section opens: a fixed direction with no Direction row, the Coding list
        # trimmed to that direction's codings, and (for 'encode') no Identify.
        self._mode = mode if mode in ('both', 'encode', 'decode') else 'both'
        self._show_direction = self._mode == 'both'
        self._show_identify = self._mode != 'encode'
        if self._mode == 'encode':
            start_dir = 'encode'
        elif self._mode == 'decode':
            start_dir = 'decode'
        else:
            start_dir = 'decode' if decode else 'encode'
        self._dir = tk.StringVar(value=start_dir)
        self._kindlabel = tk.StringVar(value=self._LBL_OF.get(kind, kind))
        try:
            self.lift()          # normal (non-transient) window so it edge-tiles
        except Exception:
            pass
        self._build(initial or '')
        self._apply_symmetry()
        self._retitle()
        self.update_idletasks()
        try:
            self.geometry('+%d+%d' % (parent.winfo_rootx() + 40,
                                      parent.winfo_rooty() + 40))
        except Exception:
            pass
        lock_popup_size(self)
        self.bind('<Escape>', lambda _e: self.destroy())

    def _retitle(self):
        self.title('%s · %s' % ('Decode' if self._dir.get() == 'decode'
                                else 'Encode', self._kindlabel.get()))

    def _build(self, initial):
        # ── Detect row (first in the popup): the detected-coding result box (fills) |
        #    green✓/red✗/orange? status box | ▲ ▼ arrows | Identify Encoding button.
        #    Identify reads each line of the Input box (one entry per line); every
        #    coding of every line is one ▲/▼ step. The status→▲ gap matches the
        #    ▼→button gap (both _GAP); the arrows grey/lock when there's one result.
        self._cands = []                  # flattened (line number, line text, coding, parameter)
        self._cand_i = 0
        self._cand_multi = False
        self._identify_ambiguous = False  # set by Identify Encoding; gates the warn
        # Detect row (Identify Encoding + its result box / arrows) — only in the
        # combined and Decode popups; the Encode popup has no Identify.
        if self._show_identify:
            det = tk.Frame(self, bg=C['bg'])
            det.pack(fill='x', padx=8, pady=(8, 4))
            Btn(det, text=' Identify Encoding ',
                command=self._detect).pack(side='right')
            self._dn_btn = Btn(det, text='▼', width=2, padx=2,
                               command=lambda: self._cand_step(1))
            self._dn_btn.pack(side='right', padx=(0, self._GAP))
            self._up_btn = Btn(det, text='▲', width=2, padx=2,
                               command=lambda: self._cand_step(-1))
            self._up_btn.pack(side='right', padx=(0, 2))
            self._det_box = StatusBox(det, size=18)
            self._det_box.pack(side='right', padx=(0, self._GAP))
            self._det_result = Entry95(det, width=26)
            self._det_result.config(state='readonly',
                                    readonlybackground=C['window'])
            self._det_result.pack(side='left', fill='x', expand=True,
                                  padx=(0, 6))
            self._set_arrows()

        # Coding dropdown + the parameter fields share ONE grid so the dropdown
        # (row 0, col 1) and the XOR key box (row 1, col 1) are the SAME width and
        # left-aligned: col 1 carries all the horizontal stretch (weight=1), col 0
        # the labels, col 2 the Direction row (combined popup) and the Caesar shift.
        grid = tk.Frame(self, bg=C['bg'])
        grid.pack(fill='x', padx=8, pady=(0 if self._show_identify else 8, 2))
        grid.columnconfigure(1, weight=1)
        # Group the codings into labelled sections (Encode only, Decode only) with
        # non-selectable divider rows; empty groups are skipped. The both-direction
        # codings ('Encode / Decode') sit at the dropdown ROOT with no header — the
        # popup already is the Encode/Decode workbench, so the heading was redundant.
        # The split popups trim the list to their own direction: the Encode popup
        # drops the decode-only codings, the Decode popup the encode-only ones.
        if self._mode == 'encode':
            allowed = {'both', 'encode'}
        elif self._mode == 'decode':
            allowed = {'both', 'decode'}
        else:
            allowed = {'both', 'encode', 'decode'}
        labels, dividers = [], []
        for d, title in _CODEC_SECTIONS:
            if d not in allowed:
                continue
            group = [l for _k, l, dd in _CODEC_KINDS if dd == d]
            if not group:
                continue
            # Only the combined popup groups the non-both codings under a header;
            # the split Encode / Decode popups show their one extra group at the
            # dropdown ROOT (no 'Encode only' / 'Decode only' section).
            if d != 'both' and self._show_direction:
                sep = divider(title)
                labels.append(sep); dividers.append(sep)
            labels.extend(group)
        # Coding dropdown pinned to the LEFT border, its label just left of it.
        tk.Label(grid, text='Coding:', bg=C['bg'], font=C['font_b']).grid(
            row=0, column=0, sticky='w', padx=(0, 4), pady=(0, 2))
        self._coding_dd = styled_dropdown(
            grid, self._kindlabel, labels,
            command=lambda _v: self._on_kind(), dividers=dividers,
            width=max(len(l) for l in labels) + 3)
        self._coding_dd.grid(row=0, column=1, sticky='we', pady=(0, 2))
        # Direction checkboxes — only in the combined ('both') popup; the split
        # Encode / Decode popups have a fixed direction and no Direction row.
        if self._show_direction:
            drow = tk.Frame(grid, bg=C['bg'])
            drow.grid(row=0, column=2, sticky='e', padx=(16, 0))
            tk.Label(drow, text='Direction:', bg=C['bg'],
                     font=C['font_b']).pack(side='left')
            self._dir_cbs = exclusive_checks(
                drow, self._dir, [('encode', 'Encode'), ('decode', 'Decode')],
                command=self._on_change, padx=(2, 0))

        # Layers (row 0, right of the Coding dropdown): how many times to apply the
        # coding — a natural number ≥ 1 (default 1). 2 double-encodes / nested-
        # decodes without chaining the tool by hand (e.g. Base64 of 'a' ×2 =
        # Base64('YQ==') = 'WVE9PQ=='; URL ×2 nests the %XX escapes again).
        # Same width as the Caesar shift box; a number spinner like the Fuzzer's
        # Delay. Sits past the Direction row in the combined popup, immediately
        # right of the dropdown in the split Encoder / Decoder popups.
        self._layers_var = tk.StringVar(value='1')
        lcell = tk.Frame(grid, bg=C['bg'])
        lcell.grid(row=0, column=(3 if self._show_direction else 2),
                   sticky='e', padx=(16, 0), pady=(0, 2))
        tk.Label(lcell, text='Layers:', bg=C['bg'],
                 font=C['font_b']).pack(side='left')
        self._layers_sb = tk.Spinbox(
            lcell, textvariable=self._layers_var, from_=1, to=99, increment=1,
            width=9, bg=C['window'], fg=C['black'], relief='sunken', bd=2,
            font=C['font'])
        self._layers_sb.pack(side='left', padx=(4, 0))
        self._layers_sb.bind('<Return>', lambda _e: self._run_codec())
        attach_tooltip(self._layers_sb,
                       'How many times to apply the coding — a natural number ≥ 1 '
                       '(default 1). 2 double-encodes / nested-decodes: the coding '
                       'is run twice (e.g. Base64 of "a" ×2 = "WVE9PQ==").')

        # Parameter fields (row 1): ONE per parameterised coding, each greyed unless
        # its coding is chosen (the Sign dialog's field mechanic). The XOR key box
        # fills col 1 — the SAME column as the dropdown, hence the same width — and
        # the Caesar shift is a narrow box in col 2.
        self._param_vars = {}
        self._param_entries = {}

        def _grid_entry(parent, key, fill):
            var = tk.StringVar()
            ent = Entry95(parent, textvariable=var,
                          **({} if fill else {'width': 9}))
            ent.bind('<Return>', lambda _e: self._run_codec())
            attach_tooltip(ent, _CODEC_PARAMS[key][1])
            self._param_vars[key] = var
            self._param_entries[key] = ent
            return ent

        tk.Label(grid, text=_CODEC_PARAMS['xor'][0], bg=C['bg'],
                 font=C['font_b']).grid(row=1, column=0, sticky='w',
                                        padx=(0, 4), pady=(0, 2))
        _grid_entry(grid, 'xor', fill=True).grid(row=1, column=1, sticky='we',
                                                 pady=(0, 2))
        ccell = tk.Frame(grid, bg=C['bg'])
        # Span through the rightmost column (the Direction/Layers column in the
        # combined popup) so the shift box pins to the row's right edge rather
        # than stopping short of the Layers spinner above it.
        ccell.grid(row=1, column=2, columnspan=2, sticky='e', padx=(16, 0),
                   pady=(0, 2))
        tk.Label(ccell, text=_CODEC_PARAMS['caesar'][0], bg=C['bg'],
                 font=C['font_b']).pack(side='left')
        _grid_entry(ccell, 'caesar', fill=False).pack(side='left', padx=(4, 0))
        self._sync_param_row()

        tk.Label(self, text='Input:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8)
        inw = tk.Frame(self, bg=C['bg'])
        inw.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.inp = dual_scrollbars(EditText95(inw, width=64, height=7,
                                             wrap='none'))
        if initial:
            self.inp.set_content(initial)
        attach_tooltip(self.inp, 'The text (one entry per line) to encode or decode; '
                       'press the Encode/Decode button below to run.')

        tk.Label(self, text='Output:', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8)
        outw = tk.Frame(self, bg=C['bg'])
        outw.pack(fill='both', expand=True, padx=8, pady=(0, 4))
        self.out = dual_scrollbars(Text95(outw, width=64, height=7, wrap='none'))

        bar = tk.Frame(self, bg=C['bg'])
        bar.pack(fill='x', padx=8, pady=(0, 8))
        # Green run button in the bottom-left; its label follows the direction and
        # its width is the wider of 'Encode'/'Decode' so it never changes size.
        self._run_btn = Btn(bar, text='Decode', command=self._run_codec,
                            width=max(len('Encode'), len('Decode')),
                            bg=C['go_bg'], fg=C['action_fg'])
        self._run_btn.pack(side='left')
        Btn(bar, text=' Copy output ', command=self._copy).pack(side='right')
        self._sync_run_btn()

    def _sync_run_btn(self):
        """Keep the run button's label matching the current direction."""
        if hasattr(self, '_run_btn'):
            self._run_btn.config(text='Decode' if self._dir.get() == 'decode'
                                 else 'Encode')

    def _run_codec(self):
        """Encode/Decode the whole Input box with the selected coding. Warns first
        only when Identify Encoding was run and found a line with several codings."""
        if self._identify_ambiguous and not messagebox.askyesno(
                'Several possible encodings',
                'Identify Encoding found more than one possible coding for an '
                'entry.\nThe selected coding may be wrong. Continue anyway?',
                parent=self):
            return
        self._recompute()

    def _apply_symmetry(self):
        """Gate the Direction checkboxes to what the selected coding supports:
        a decode-only coding forces Decode and disables Encode; an encode-only one
        forces Encode and disables Decode; a symmetric coding allows both. A no-op
        in the split popups, whose direction is fixed and whose Coding list only
        offers codings that support that direction."""
        if not self._show_direction:
            return
        d = _CODEC_DIR.get(self._KEY_OF.get(self._kindlabel.get()), 'both')
        if d == 'decode':
            self._dir.set('decode')
        elif d == 'encode':
            self._dir.set('encode')
        try:
            self._dir_cbs[0].config(            # Encode
                state='normal' if d in ('both', 'encode') else 'disabled')
            self._dir_cbs[1].config(            # Decode
                state='normal' if d in ('both', 'decode') else 'disabled')
        except Exception:
            pass

    def _on_kind(self):
        self._apply_symmetry()
        self._on_change()

    def _on_change(self):
        # No live transform any more — the Encode/Decode button runs it. Changing
        # the direction/coding only retitles, relabels the button and (en/dis)ables
        # the parameter row.
        self._retitle()
        self._sync_run_btn()
        self._sync_param_row()

    def _sync_param_row(self):
        """Enable only the selected coding's parameter field; grey out the rest."""
        if not hasattr(self, '_param_entries'):
            return
        cur = self._KEY_OF.get(self._kindlabel.get())
        for key, ent in self._param_entries.items():
            try:
                ent.config(state='normal' if key == cur else 'disabled')
            except tk.TclError:
                pass

    def _set_detect(self, text, state):
        """Fill the result box + drive the status box. `state`: 'ok' (green ✓),
        'ambiguous' (orange ?), 'fail' (red ✗), '' (clear)."""
        self._det_result.config(state='normal')
        self._det_result.delete(0, 'end')
        self._det_result.insert(0, text)
        self._det_result.config(state='readonly')
        {'ok': self._det_box.success, 'ambiguous': self._det_box.question,
         'fail': self._det_box.fail}.get(state, self._det_box.clear)()

    def _set_arrows(self):
        """Enable the ▲/▼ only while there's a previous/next candidate to step to;
        a single (or no) candidate greys and locks both, like the Encode checkbox
        under a decode-only coding."""
        n, i = len(self._cands), self._cand_i
        self._up_btn.config(state='normal' if (n > 1 and i > 0) else 'disabled')
        self._dn_btn.config(state='normal' if (n > 1 and i < n - 1) else 'disabled')

    def _apply_candidate(self):
        """Point the Coding dropdown + direction at the current (line, coding) step
        and update the result box. The status box is orange ? only when a single
        line has several codings; the Output is left for the Encode/Decode button.
        The pseudo-candidate 'hash' just reports "probably a hash"."""
        line_no, _line, key, param = self._cands[self._cand_i]
        n = len(self._cands)
        prefix = 'Line %d: ' % line_no if self._cand_multi else ''
        counter = '  (%d/%d)' % (self._cand_i + 1, n) if n > 1 else ''
        state = 'ambiguous' if self._identify_ambiguous else 'ok'
        if key == 'hash':
            self._set_detect(prefix + 'probably a hash' + counter, state)
            self._set_arrows()
            return
        self._kindlabel.set(self._LBL_OF.get(key, key))
        self._apply_symmetry()
        self._dir.set('decode')
        if param is not None:             # the guessed Caesar shift / XOR key
            self._param_vars[key].set(param)
        self._set_detect(prefix + self._LBL_OF.get(key, key) + counter, state)
        self._set_arrows()
        self._on_change()

    def _cand_step(self, d):
        if not self._cands:
            return
        self._cand_i = max(0, min(len(self._cands) - 1, self._cand_i + d))
        self._apply_candidate()

    def _detect(self):
        """Identify each line of the Input box (one entry per line). Every coding of
        every line is one ▲/▼ step; the orange ? shows when a single line has more
        than one coding, which also arms the pre-run warning."""
        raw = self.inp.get('1.0', 'end-1c')
        whole = codec_detect_whole(raw.replace(self._NUL, '\x00'))
        lines = [(i, ln.strip()) for i, ln in enumerate(raw.split('\n'), 1)
                 if ln.strip()]
        if whole:                         # compressed / multi-line JSON / binary XOR
            lines = [(1, raw)]
        self._cand_multi = len(lines) > 1
        cands, ambiguous = [], False
        for i, ln in lines:
            codings = whole or codec_candidates(ln)
            ambiguous = ambiguous or len(codings) > 1
            cands.extend((i, ln, k, p) for k, p in codings)
        self._cands = cands
        self._cand_i = 0
        self._identify_ambiguous = ambiguous
        if not lines:                     # nothing typed → stay idle, no error
            self._set_detect('', '')
            self._set_arrows()
            return
        if not cands:
            self._set_arrows()
            self._set_detect('no coding detected', 'fail')
            return
        self._apply_candidate()

    def _layers(self):
        """The Layers count — how many times the coding is applied. A natural
        number ≥ 1 (default 1); anything unreadable or below 1 falls back to 1."""
        try:
            n = int((self._layers_var.get() or '').strip())
        except (TypeError, ValueError):
            return 1
        return n if n >= 1 else 1

    def _recompute(self):
        src = self.inp.get('1.0', 'end-1c')
        if not src:                       # empty input → empty output (no error)
            self.out.set_content('')
            return
        kind = self._KEY_OF.get(self._kindlabel.get())
        layers = self._layers()           # apply the coding this many times
        if kind in self._BINARY_KINDS:
            src = src.replace(self._NUL, '\x00')
        if kind == 'xor':                 # XOR with the key from the XOR field
            kb = parse_xor_key(self._param_vars['xor'].get())
            if not kb:
                warn_unavailable(self, 'XOR',
                                 'Enter a key in the XOR key box (e.g. 8, 0x1f, '
                                 '"8 2 255", a hex blob like deadbeef, or text).')
                return
            out = src
            for _ in range(layers):
                out = codec_xor(out, kb)
            self._show_output(out)
            return
        if kind == 'caesar':              # Caesar / ROT-N shift from its field
            try:
                n = int((self._param_vars['caesar'].get() or '').strip(), 0)
            except ValueError:
                warn_unavailable(self, 'Caesar / ROT-N',
                                 'Enter a whole-number shift in the box '
                                 '(e.g. 3, 13 or -5).')
                return
            decode = self._dir.get() == 'decode'
            out = src
            for _ in range(layers):
                out = codec_caesar(out, n, decode=decode)
            self.out.set_content(out)
            return
        fn = codec_decode if self._dir.get() == 'decode' else codec_encode
        out = src
        for _ in range(layers):
            out = fn(out, kind)
        self._show_output(out)

    def _show_output(self, text):
        self.out.set_content(text.replace('\x00', self._NUL))

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.out.get('1.0', 'end-1c'))


def _open_app_tool(opener):
    """Open a single-instance app-level tool window (Servitor / Tips) from an
    Options ▾ menu — parented on the main window and handed the live app."""
    app = globals().get('_LIVE_APP')
    parent = getattr(app, 'root', None)
    if parent is None:
        try:
            parent = tk._get_default_root()
        except Exception:
            parent = getattr(tk, '_default_root', None)
    return opener(parent, app)


def _open_ai_helper():
    """Open the AI (Wizard) popup from an Options ▾ menu — the live app owns the
    single Wizard window (opens or focuses it)."""
    app = globals().get('_LIVE_APP')
    if app is not None and hasattr(app, '_open_wizard'):
        app._open_wizard()


def _open_manage_ai():
    """Open the Manage AI popup (provider, Ollama host / model or Claude model,
    Wizard character toggle) from an Options ▾ menu — the live app owns it."""
    app = globals().get('_LIVE_APP')
    if app is not None and hasattr(app, '_open_manage_ai'):
        app._open_manage_ai()


def guidance_rows():
    """The 'Guidance' section every Options ▾ carries: **Tips** (the offline
    reader over the bundled web-security material) and the **AI-Helper** sub-section, whose rows are
    **Manage AI** (the AI backend settings) and **Wizard** (the animated Wizard
    assistant). standard_menu_order sorts it into its alphabetical place ('G')
    like every other section."""
    return [(divider('Guidance'), None),
            ('Tips', lambda: _open_app_tool(open_tips)),
            (subdivider('AI-Helper'), None),
            ('Manage AI', _open_manage_ai),
            ('Wizard', _open_ai_helper)]


def _empty_tool_ctx():
    """(parent, on_save) for opening a Send-to tool EMPTY from a Tools section: the
    main window as the parent (so the tool window outlives the menu) and the live
    app's graph-add as the save sink, so a saved Repeater / Fuzzer hit still lands
    in the Site Structure. Both degrade to None when there is no live app."""
    app = globals().get('_LIVE_APP')
    parent = getattr(app, 'root', None)
    if parent is None:
        try:
            parent = tk._get_default_root()
        except Exception:
            parent = getattr(tk, '_default_root', None)
    on_save = getattr(app, '_add_edited_node', None) if app is not None else None
    return parent, on_save


def send_tools_rows():
    """The Send-to tools, offered in every Options ▾ **Tools** section as EMPTY
    standalone windows — open the Repeater / Fuzzer / Deobfuscator / Disassembler /
    Clickjacker / Console / Sheller with blank inputs, no transaction needed. The
    right-click 'Send' section still seeds the same tools from the selected
    transaction (and keeps the 'Send to' labels); this is the no-selection
    counterpart, so the labels here are the bare tool names. 'Save in Site
    Structure' (the former 'Send to Graph') has no empty form (it turns a
    transaction INTO a node), so it is omitted."""
    def repeater():
        parent, on_save = _empty_tool_ctx()
        open_repeater(parent, SiteNode(url=''), on_save=on_save)

    def fuzzer():
        parent, on_save = _empty_tool_ctx()
        FuzzerDialog(parent, SiteNode(url=''), on_save=on_save)

    def deobfuscator():
        parent, on_save = _empty_tool_ctx()
        DeobfuscatorDialog(parent, '', None, on_save)

    def disassembler():
        parent, on_save = _empty_tool_ctx()
        DisassemblerDialog(parent, b'', None, on_save)

    def clickjacker():
        parent, on_save = _empty_tool_ctx()
        ClickjackerDialog(parent, SiteNode(url=''), on_save=on_save)

    def domer():
        # Empty standalone DOMer: the DOM-Invader-style DOM-vulnerability
        # workbench opens with a blank target box; the operator types a URL,
        # picks a mode, and runs the headless capture actions. No graph node.
        parent, _ = _empty_tool_ctx()
        DOMerDialog(parent)

    def console():
        parent, _ = _empty_tool_ctx()
        ConsoleDialog(parent, '')

    def sheller():
        # Empty standalone Sheller: open the merged terminal with no target. It
        # walks the operator through URL / parameter / method in-line, then drops
        # into the command prompt; Save in Site Structure persists every
        # interaction via on_save, exactly like the other empty Send-to tools.
        parent, on_save = _empty_tool_ctx()
        WebShellDialog(parent, SiteNode(url=''), on_save=on_save)

    def metachanger():
        # Empty standalone Metachanger: the native image-metadata workbench. Open
        # an image, edit its Comment / EXIF text fields, inspect every byte of
        # structure, and save under any extension — the polyglot technique with no
        # external exiftool binary. It produces no graph node, so no on_save.
        parent, _ = _empty_tool_ctx()
        MetachangerDialog(parent)

    return [
        ('Repeater', repeater),
        ('Fuzzer', fuzzer),
        ('Deobfuscator', deobfuscator),
        ('Disassembler', disassembler),
        ('Clickjacker', clickjacker),
        ('DOMer', domer),
        ('Console', console),
        ('Sheller', sheller),
        ('Metachanger', metachanger),
    ]


def tools_rows(widgets, popup_parent, extra=()):
    """The Tools section every Options ▾ carries: Encoder, Decoder, Signer, Cracker,
    Encrypter, CSRFer and Servitor, each opened on the current text selection of `widgets` (a list,
    or a callable returning one; [] when the menu has no text box), then the
    Send-to tools (Repeater, Fuzzer, …, Sheller) as empty standalone windows
    (see `send_tools_rows`). `extra` rows (`(label, command)`), when given, are
    appended at the end of the section for that one menu."""
    return [
        (divider('Tools'), None),
        ('Encoder',
         lambda: _CodecDialog(popup_parent, 'base64',
                              initial=_menu_selection(widgets), mode='encode')),
        ('Decoder',
         lambda: _CodecDialog(popup_parent, 'base64',
                              initial=_menu_selection(widgets), mode='decode')),
        ('Signer', lambda: _SignDialog(popup_parent, _menu_selection(widgets))),
        ('Cracker', lambda: _CrackDialog(popup_parent, _menu_selection(widgets))),
        ('Encrypter',
         lambda: _EncryptDialog(popup_parent, _menu_selection(widgets))),
        ('CSRFer', lambda: _CSRFDialog(popup_parent)),
        ('Servitor', lambda: _open_app_tool(open_servitor)),
    ] + send_tools_rows() + list(extra)


def toolkit_items(widgets, popup_parent, show_media=False, crlf=True,
                  body_sides=None, reset_view=None):
    """The shared `(label, command)` items for an Options ▾ dropdown — **Encode /
    Decode**, **Sign**, **Crack**, **Encrypt** over the current text selection of `widgets`,
    **Save … body** rows for its filled body boxes, and (when `show_media`) the
    View checkboxes: Show media / Decompress bodies / Pretty-print bodies.
    `crlf=False` drops the 'Send body as CRLF' row (for read-only viewers).
    `body_sides` (e.g. ('response',)) limits which sides' body-save rows appear.
    `reset_view`, when given, adds a 'Reset view' row to the View section (re-
    centres the panel's resize bars)."""
    items = tools_rows(widgets, popup_parent)
    items += body_save_rows(widgets, sides=body_sides)   # exact body bytes
    if show_media or reset_view is not None:
        items.append((divider('View'), None))
        if reset_view is not None:
            items.append(('Reset view', reset_view))
        if show_media:
            items += media_toggle_rows(crlf=crlf)
    return items


def build_codec_menus(parent, widgets, side='right', show_media=False,
                      extra_items=None, body_sides=None, do_pack=True, crlf=True,
                      reset_view=None):
    """A single static-labelled **Options ▾** dropdown (`scroll_menu`) holding the
    toolkit items (Encode/Decode, Sign, Crack, Encrypt, Show media) over `widgets`. Returns
    the Btn — `.open_menu` opens it (panels wire it to right-click). `extra_items`
    (a list, or a callable returning one, of `(label, command)` rows — `divider()`
    rows allowed) is appended after the toolkit items (e.g. the Proxy's History /
    Open Browser). `body_sides` limits which sides' body-save rows appear; `crlf=
    False` drops the 'Send body as CRLF' View row (for viewers with no request
    body, e.g. the Console)."""
    def items():
        its = list(toolkit_items(widgets, parent, show_media, crlf=crlf,
                                 body_sides=body_sides, reset_view=reset_view))
        extra = extra_items() if callable(extra_items) else extra_items
        if extra:
            its += list(extra)
        its += guidance_rows()          # Guidance (Tips + AI-Helper) sits last
        return its
    b = scroll_menu(parent, 'Options', items, width=10)
    if do_pack:                      # caller places it itself when do_pack=False
        b.pack(side=side, padx=2)
    return b


# ─────────────────────────────────────────────
# Syntax colouring — the OWASP ZAP look over request/response header & body boxes.
# The lexing lives in syntax.py (detect_lang / highlight_spans / SYNTAX_COLORS);
# this paints its spans as Tk text tags, re-painting (debounced) after edits.
# ─────────────────────────────────────────────
import bisect
import weakref

_SYN_DEBOUNCE_MS = 300
# Tk tagging cost grows with the span count, so the UI paints at most this many
# chars even when the lexer's own cap (SYNTAX_MAX_CHARS) is higher.
_SYN_UI_MAX_CHARS = 500_000
# Tk's text widget slows down superlinearly with many tag ranges on ONE line
# (a minified 197 KB CSS line with ~27k spans took 105 s to paint and 59 s to
# delete — the History "freeze"), so only the first _SYN_MAX_COL columns of each
# line are coloured; the rest of a long line stays plain.
_SYN_MAX_COL = 2000
_SYN_PREFIX = 'syn_'


def _head_ctype(head_text):
    """The Content-Type value in a raw header block ('' when absent)."""
    m = re.search(r'(?im)^content-type:[ \t]*([^\r\n]*)', head_text or '')
    return m.group(1).strip() if m else ''


def _syn_font(style):
    """The mono font with a SYNTAX_COLORS `font_style` ('bold', 'italic', …)."""
    return tuple(C['mono'][:2]) + tuple(
        w for w in (style or '').split() if w != 'normal')


def _syn_paint(txt):
    """Re-tag `txt` from scratch: header boxes lex as 'http-headers', body boxes
    by their paired header box's Content-Type (+ content sniffing)."""
    st = txt._syn
    st['job'] = None
    _crlf_view(txt)             # re-hide/show '\r' after edits / pastes too
    g = globals()
    spans_fn = g.get('highlight_spans')
    try:
        for name in st['painted']:
            txt.tag_remove(name, '1.0', 'end')
        st['painted'] = set()
        if spans_fn is None:
            return
        text = txt.get('1.0', 'end-1c')
        cap = min(g.get('SYNTAX_MAX_CHARS', _SYN_UI_MAX_CHARS), _SYN_UI_MAX_CHARS)
        if not text or len(text) > cap:
            return
        if st['role'] == 'head':
            lang = 'http-headers'
        else:
            head = st['head']
            ctype = _head_ctype(head.get('1.0', 'end-1c')) if head is not None else ''
            detect = g.get('detect_lang')
            lang = detect(ctype, text) if detect else 'text'
        if lang == 'text':
            return
        spans = spans_fn(text, lang)
    except tk.TclError:
        return
    if not spans:
        return
    # char offset → 'line.col' through a line-start table (Tk columns are chars).
    starts = [0] + [m.end() for m in re.finditer('\n', text)]

    def pos(off):
        ln = bisect.bisect_right(starts, off) - 1
        return ln, off - starts[ln]
    ranges = {}
    for tag, a, b in spans:
        if b <= a:
            continue
        la, ca = pos(a)
        if ca >= _SYN_MAX_COL:
            continue                    # past the coloured prefix of a long line
        lb, cb = pos(b)
        cb = min(cb, _SYN_MAX_COL)
        ranges.setdefault(tag, []).extend(
            ('%d.%d' % (la + 1, ca), '%d.%d' % (lb + 1, cb)))
    colors = g.get('SYNTAX_COLORS') or {}
    try:
        for tag, rs in ranges.items():
            name = _SYN_PREFIX + tag
            spec = colors.get(tag) or {}
            txt.tag_configure(name, foreground=spec.get('foreground', C['black']),
                              font=_syn_font(spec.get('font_style')))
            txt.tag_add(name, *rs)
            txt.tag_lower(name)     # selection / search / diff tags stay on top
            st['painted'].add(name)
    except tk.TclError:
        pass


def _syn_cancel(txt):
    """Cancel `txt`'s pending repaint (the box is going away)."""
    st = getattr(txt, '_syn', None)
    if st and st['job'] is not None:
        try:
            txt.after_cancel(st['job'])
        except Exception:
            pass
        st['job'] = None


def _syn_schedule(txt, delay=_SYN_DEBOUNCE_MS):
    """(Re)arm the debounced repaint of `txt`."""
    st = txt._syn
    if st['job'] is not None:
        try:
            txt.after_cancel(st['job'])
        except Exception:
            pass
    try:
        st['job'] = txt.after(delay, lambda: _syn_paint(txt))
    except tk.TclError:
        st['job'] = None


def _syn_changed(txt, delay):
    """`txt` changed — repaint it, and the body boxes whose language it drives."""
    _syn_schedule(txt, delay)
    for peer in txt._syn['peers']:
        _syn_schedule(peer, delay)


def attach_syntax(txt, role='body', head=None):
    """ZAP-style syntax colouring for a request/response box. `role` is 'head'
    (status line + headers) or 'body'; a body's language comes from `head`'s
    Content-Type. Repaints whenever set_content() replaces the text and, in an
    editable box, ~300 ms after the user stops typing/pasting. The tags only
    colour text (they sit below 'sel'), so editing, search and the Options-menu
    selection tools are unaffected."""
    _install_body_guard(txt)
    txt._syn = {'role': role, 'head': head, 'job': None,
                'painted': set(), 'peers': []}
    # A repaint still queued when the box dies would fire into a deleted Tcl
    # command — or into a NEW callback that reused its id-based name, called with
    # no arguments (seen as "<lambda>() missing 'e'" in the test suite).
    txt.bind('<Destroy>', lambda e=None: (e is None or e.widget is txt)
             and _syn_cancel(txt), add='+')
    if head is not None and hasattr(head, '_syn'):
        head._syn['peers'].append(txt)
    orig = txt.set_content

    def set_content(text, *a):
        orig(text, *a)
        _syn_changed(txt, 1)      # coalesces the head→body pair into one paint
    txt.set_content = set_content
    if isinstance(txt, EditText95):
        for seq in ('<KeyRelease>', '<<Paste>>', '<<Cut>>', '<<Undo>>', '<<Redo>>'):
            txt.bind(seq, lambda _e=None: _syn_changed(txt, _SYN_DEBOUNCE_MS),
                     add='+')
    return txt


# ─────────────────────────────────────────────
# Worker → UI hand-off. Tk must only be touched from the main thread — not even
# winfo_exists()/after() from a worker ("main thread is not in main loop", or
# worse in the app). A worker posts callables to a widget's UiInbox; the UI
# thread drains it with after() polling while the widget lives. After the
# widget is destroyed the inbox is closed and posts are dropped (a plain flag —
# no Tk call). UiInbox.of(root) outlives every dialog (e.g. for the Wizard).
# ─────────────────────────────────────────────
class UiInbox:
    """Thread-safe queue of callables run on the UI thread for one widget."""

    INTERVAL_MS = 40

    def __init__(self, widget):
        self.closed = False
        self._q = queue.Queue()
        self._w = widget
        self._job = None
        widget.bind('<Destroy>', lambda e=None: (e is None or e.widget is widget)
                    and self.close(), add='+')
        self._job = widget.after(self.INTERVAL_MS, self._drain)

    @classmethod
    def of(cls, widget):
        """The widget's inbox, created on first use — call on the UI thread."""
        box = getattr(widget, '_ui_inbox', None)
        if box is None or box.closed:
            box = widget._ui_inbox = cls(widget)
        return box

    def post(self, fn):
        """Worker side: run fn() on the UI thread soon (dropped once closed)."""
        if not self.closed:
            self._q.put(fn)

    def close(self):
        self.closed = True
        if self._job is not None:
            try:
                self._w.after_cancel(self._job)
            except Exception:
                pass
            self._job = None

    def _drain(self):
        self._job = None
        if self.closed:
            return
        while True:
            try:
                fn = self._q.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                import traceback
                traceback.print_exc()
            if self.closed:
                return
        try:
            self._job = self._w.after(self.INTERVAL_MS, self._drain)
        except tk.TclError:
            self.closed = True


# ─────────────────────────────────────────────
# Byte-faithful body boxes. Tk's Text silently drops everything from the first
# NUL (a 1838-byte WebP read back as "RIFF" + 2 chars), so every request/response
# box shows C0 controls as control pictures (media.py body_pictures, 1:1) and
# copies them back as the real chars. fill_body() fills a body box from RAW
# bytes (+ headers: Content-Encoding via proxy.py's decode_body) — UTF-8 text
# as text, anything else 1 byte → 1 char — and read_body() gives back the exact
# bytes the box stands for (the original ones while it is unedited).
# ─────────────────────────────────────────────
_BODY_BOXES = weakref.WeakSet()       # every guarded box (pretty toggle refresh)
_PRETTY_SKIP = re.compile('[\ufffd\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


def _body_setting(key):
    """A persisted body-view toggle (default on), live settings first."""
    live = globals().get('_live_settings', lambda _s=None: None)()
    try:
        src = live if live is not None else load_settings()
        return bool(src.get(key, True))
    except Exception:
        return True


def _set_body_setting(key, on):
    """Store a body-view toggle in the live settings (so the app's next save
    keeps it) and in the settings file."""
    live = globals().get('_live_settings', lambda _s=None: None)()
    if live is not None:
        live[key] = bool(on)
    try:
        st = load_settings()
        st[key] = bool(on)
        save_settings(st)
    except Exception:
        pass


def pretty_enabled():
    """The persisted 'Pretty-print bodies' toggle (default on)."""
    return _body_setting('pretty_bodies')


def decompress_enabled():
    """The persisted 'Decompress bodies' toggle (default on): body boxes show
    a Content-Encoded body decoded; off → the wire bytes exactly as sent."""
    return _body_setting('decompress_bodies')


def entities_enabled():
    """The persisted 'Decode HTML entities' toggle (default on): body boxes
    show &#39; / &amp; / &lt; … as the characters they stand for; off → the
    references exactly as sent. Display only (see _entity_display)."""
    return _body_setting('decode_entities')


def text_decode_enabled():
    """The persisted 'Decode text' toggle (default on): body bytes show as
    UTF-8 / declared-charset text; off → every byte as one char (latin-1), the
    way a raw view shows them. Display only — what is sent stays byte-exact."""
    return _body_setting('decode_text')


# ── Show as CRLF (Manage proxy) — DISPLAY ONLY ──────────────────────────────
# A '\r' in a request/response box is drawn by the UI font as a music note
# (♪). With 'Show as CRLF' OFF (default) every '\r' is hidden with an `elide`
# tag; ON shows it — ♪, then the line break of its '\n'. The character always
# stays in the box, so copy / read-back / what is sent are byte-exact and the
# 'Send body as CRLF' behaviour is untouched either way.
_CRLF_TAG = 'crlf_hidden'


def show_crlf_enabled():
    """The persisted 'Show as CRLF' toggle (default off)."""
    live = globals().get('_live_settings', lambda _s=None: None)()
    try:
        src = live if live is not None else load_settings()
        return bool(src.get('show_crlf', False))
    except Exception:
        return False


def set_show_crlf(on):
    """Persist 'Show as CRLF' and re-apply it to every open request/response
    box."""
    _set_body_setting('show_crlf', on)
    for box in list(_BODY_BOXES):
        _crlf_view(box)


def _crlf_view(txt):
    """Hide (Show as CRLF off) or show every '\r' in `txt` — an elide tag, so
    the text itself never changes."""
    try:
        txt.tag_remove(_CRLF_TAG, '1.0', 'end')
        if show_crlf_enabled():
            return
        txt.tag_configure(_CRLF_TAG, elide=True)
        idx = '1.0'
        while True:
            idx = txt.search('\r', idx, 'end')
            if not idx:
                break
            txt.tag_add(_CRLF_TAG, idx)
            idx = '%s+1c' % idx
    except tk.TclError:
        pass


def _refresh_body_boxes():
    for box in list(_BODY_BOXES):
        try:
            if box.winfo_exists():
                _body_replay(box)
        except tk.TclError:
            pass


def toggle_pretty():
    """Flip Pretty-print bodies and re-render every box."""
    _set_body_setting('pretty_bodies', not pretty_enabled())
    _refresh_body_boxes()


def toggle_decompress():
    """Flip Decompress bodies and re-render every box (display only — what is
    sent stays byte-exact, see wire_body)."""
    _set_body_setting('decompress_bodies', not decompress_enabled())
    _refresh_body_boxes()


def toggle_entities():
    """Flip Decode HTML entities and re-render every box."""
    _set_body_setting('decode_entities', not entities_enabled())
    _refresh_body_boxes()


def toggle_text_decode():
    """Flip Decode text and re-render every box."""
    _set_body_setting('decode_text', not text_decode_enabled())
    _refresh_body_boxes()


def pretty_toggle_rows():
    """The '☑ Pretty-print bodies' Options ▾ row."""
    return mark_rows([('pretty', 'Pretty-print bodies')],
                     lambda _v: pretty_enabled(), lambda _v: toggle_pretty())


# Every human-readable pre-processing of a body box, each its own checkbox, so
# a body can be read either way: readable, or exactly as it is on the wire.
# (key, label, is_on, toggle) — body_view_rows() and the Compare popup use it.
BODY_VIEW_TOGGLES = (
    ('decompress', 'Decompress bodies', lambda: decompress_enabled(),
     lambda: toggle_decompress()),
    ('pretty', 'Pretty-print bodies', lambda: pretty_enabled(),
     lambda: toggle_pretty()),
    ('entities', 'Decode HTML entities', lambda: entities_enabled(),
     lambda: toggle_entities()),
    ('decode_text', 'Decode text', lambda: text_decode_enabled(),
     lambda: toggle_text_decode()),
)


def body_view_rows():
    """The body-view checkboxes (BODY_VIEW_TOGGLES): Decompress bodies,
    Pretty-print bodies, Decode HTML entities, Decode text."""
    fns = {k: (on, flip) for k, _l, on, flip in BODY_VIEW_TOGGLES}
    return mark_rows([(k, label) for k, label, _on, _f in BODY_VIEW_TOGGLES],
                     lambda k: fns[k][0](), lambda k: fns[k][1]())


def node_body(node, side):
    """(raw, headers, text) to fill_body a SiteNode's 'req' / 'resp' body: the
    recorded wire bytes (*_raw) with the node's headers; else bytes already
    decoded (a media resp_bytes, or the text form) WITHOUT Content-Encoding, so
    nothing tries to decode them twice. raw None → no body."""
    headers = dict(getattr(node, side + '_headers', None) or {})
    text = getattr(node, side + '_body', None) or ''
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode('utf-8', 'replace')
    raw = getattr(node, side + '_raw', None)
    if raw is not None:
        return bytes(raw), headers, text
    plain = {k: v for k, v in headers.items() if k.lower() != 'content-encoding'}
    if side == 'resp' and getattr(node, 'resp_bytes', None) is not None:
        return bytes(node.resp_bytes), plain, text
    if not text:
        return None, plain, ''
    return text.encode('utf-8', 'surrogatepass'), plain, text


def _pretty_for(txt, text):
    """(shown text, note, decode) for a body box: `text` pretty-printed when the
    box is a body, Options ▸ Pretty-print bodies is on, the text is code
    (pretty_format's languages) and not binary-ish. `decode` says whether the
    box should also show HTML character references decoded (&#39; → ') — every
    body box, read-only or editable, whenever Options ▸ Decode HTML entities is
    on, independently of Pretty-print (see _entity_display). Editable boxes only FORMAT through fill_body (their bytes
    come from read_body, which maps edits back onto the original layout — the
    formatting and the decoding never reach the wire)."""
    syn = getattr(txt, '_syn', None)
    fmt = globals().get('pretty_format')
    if (not syn or syn['role'] != 'body' or not text
            or getattr(txt, '_fill_binary', False)
            or _PRETTY_SKIP.search(text[:65536])):
        return text, '', False
    decode = entities_enabled() and len(text) <= PRETTY_MAX_CHARS
    if not pretty_enabled():
        return text, '', decode
    if fmt is None or (isinstance(txt, EditText95)
                       and not getattr(txt, '_filling', False)):
        return text, '', decode
    try:
        # fill_body's own headers win over the paired head box's text
        ctype = getattr(txt, '_fill_ctype', '') or (
            _head_ctype(syn['head'].get('1.0', 'end-1c'))
            if syn['head'] is not None else '')
        lang = detect_lang(ctype, text)
    except Exception:
        return text, '', decode
    if lang not in PRETTY_LANGS:
        return text, '', decode
    if len(text) > PRETTY_MAX_CHARS:
        return text, 'not pretty-printed (over %s)' % body_size_label(
            PRETTY_MAX_CHARS), False
    out = fmt(text, lang)
    if out is None or out == text:
        return text, '', decode
    return out, 'pretty-printed %s' % _pretty_label(lang, ctype, text), decode


def _entity_display(txt, shown, note, decode):
    """The box text with HTML character references decoded (when `decode`),
    remembering how to map edits back (txt._ent, see entity_undecode_edit)."""
    txt._ent = None
    if not decode:
        return shown, note
    dec, spans = entity_decode_map(shown)
    if not spans:
        return shown, note
    txt._ent = (shown, dec, spans)
    return dec, (note + ' · ' if note else '') + 'decoded HTML entities'


def _pretty_label(lang, ctype, text):
    """'HTML' / 'XML' / 'SVG/XML' / 'JSON' / 'JS' / 'CSS' for the note."""
    if lang == 'xml' and ('svg' in (ctype or '').lower()
                          or '<svg' in text[:4096].lower()):
        return 'SVG/XML'
    return lang.upper()


def _install_body_guard(txt):
    """Make txt.set_content NUL-safe and Ctrl-C copy the real chars; body boxes
    show code pretty-printed (see _pretty_for); hovering a box shows its note
    (decoded / binary / pretty …). A plain set_content drops fill_body's state."""
    if getattr(txt, '_body_guard', False):
        return
    txt._body_guard = True
    txt._body = None
    txt._last_fill = None
    txt._body_note_text = ''
    txt._ent = None
    _BODY_BOXES.add(txt)
    orig = txt.set_content

    def set_content(text, *a):
        txt._body = None
        text = text if isinstance(text, str) else ('' if text is None else str(text))
        shown, note, decode = _pretty_for(txt, text)
        pretty = shown is not text
        pics = globals().get('body_pictures') or (lambda t: t)
        # decode after the control pictures (1:1, and never produced by a
        # decoded reference), so the spans index the box text itself
        shown, note = _entity_display(txt, pics(shown), note, decode)
        txt._pretty_state = (note, pretty)
        if not getattr(txt, '_filling', False):
            txt._last_fill = ('set', text, a)
            _body_note(txt, note)
        txt._set_src = pics(text)               # body_source_text() for this box
        txt._set_shown = shown
        orig(txt._set_shown, *a)
        _crlf_view(txt)                         # Show as CRLF (display only)
    txt.set_content = set_content
    txt.bind('<<Copy>>', lambda _e=None: _body_copy(txt), add='+')
    # The box's note (decoded / binary / pretty / cut) shows in the shared
    # menu-styled help tooltip when the pointer rests on the box.
    attach_tooltip(txt, lambda t=txt: body_note(t))


def _body_replay(txt):
    """Re-render a box's last content (after an Options ▸ View switch)."""
    last = getattr(txt, '_last_fill', None)
    try:
        if not last:
            return
        if last[0] == 'fill':
            fill_body(txt, *last[1:])
        else:
            txt.set_content(last[1], *last[2])
    except tk.TclError:
        pass


def _body_copy(txt):
    """Copy the selection with control pictures turned back into their chars —
    except NUL, which the Tk clipboard cannot carry (it cuts the text there), so
    it stays '␀' and positions stay 1:1. Exact bytes: Options ▸ Save body…."""
    try:
        sel = txt.get('sel.first', 'sel.last')
    except tk.TclError:
        return 'break'
    un = globals().get('body_unpictures')
    if un:
        sel = '␀'.join(un(part) for part in sel.split('␀'))
    txt.clipboard_clear()
    txt.clipboard_append(sel)
    return 'break'


def _body_note(txt, msg):
    """Remember what the box shows ('decoded from gzip · pretty-printed JSON'…)
    for its hover tooltip (body_note)."""
    txt._body_note_text = msg or ''


def body_note(txt) -> str:
    """The box's note: how its body is shown (decoded / binary / pretty / cut)."""
    return getattr(txt, '_body_note_text', '') or ''


def _box_side(txt):
    """'request' / 'response' for a body box (from its paired head box)."""
    syn = getattr(txt, '_syn', None)
    try:
        first = syn['head'].get('1.0', '1.end') if syn and syn['head'] else ''
    except tk.TclError:
        first = ''
    return 'response' if first.startswith('HTTP/') else 'request'


def body_save_rows(widgets, sides=None):
    """Options ▾ rows to save each filled body box's exact bytes — 'Save
    request body…' and, for a body shown decoded from a Content-Encoding, 'Save
    request body as sent on the wire (gzip)…'. `widgets` is a list or a
    callable returning one (non-body / empty boxes are skipped). `sides`, when
    given (e.g. ('response',)), keeps only boxes on those sides."""
    boxes = widgets() if callable(widgets) else (widgets or [])
    rows = []
    for box in boxes:
        st = getattr(box, '_body', None)
        if not st or (st.get('data') is None and st.get('wire') is None):
            continue
        side = _box_side(box)
        if sides is not None and side not in sides:
            continue
        rows.append(('Save %s body…' % side,
                     lambda b=box: _body_save_bytes(b, read_body(b))))
        if st.get('wire') is not None and st.get('coding') and \
                st.get('wire') != st.get('data'):
            rows.append(('Save %s body as sent on the wire (%s)…'
                         % (side, st['coding']),
                         lambda b=box, w=st['wire']: _body_save_bytes(b, w)))
    return ([(divider('Save'), None)] + rows) if rows else []


def _body_save_bytes(txt, data):
    path = filedialog.asksaveasfilename(parent=txt, title='Save body as',
                                        initialfile='body.bin')
    if not path:
        return
    try:
        with open(path, 'wb') as f:
            f.write(data or b'')
        dbg_ok('body saved', cat='helpers', bytes=len(data or b''))
    except Exception as e:
        dbg_warn('saving body to file failed', cat='helpers', err=e)
        messagebox.showerror('Save body', str(e), parent=txt)


def fill_body(txt, raw, headers=None, text=None):
    """Fill a body box from the body's RAW bytes and its message headers.
    Content-Encoding is undone via decode_body (proxy.py) when Options ▸
    Decompress bodies is on; UTF-8 (or declared-charset) text shows as text,
    other bytes 1 byte → 1 char. The box's note (hover tooltip) says what was
    done. A read-only box over BODY_DISPLAY_MAX ends with a visible '[… showing
    first N KB of X …]' line. raw=None falls back to `text` (records without
    raw bytes). A response box with a media view gets the decoded bytes too."""
    txt._last_fill = ('fill', raw, headers, text)
    headers = headers or {}
    ctype = next((v for k, v in headers.items()
                  if k.lower() == 'content-type'), '') if hasattr(
                      headers, 'items') else ''
    notes, data, binary = [], None, False
    coding, decoded = '', False
    if raw is None and text and not text_decode_enabled() and \
            any(ord(c) > 0x7f for c in text):
        # 'Decode text' off: show the text's bytes, one char each — treat its
        # UTF-8 bytes as the raw body (already decoded: no Content-Encoding).
        raw = text.encode('utf-8', 'surrogatepass')
        headers = {k: v for k, v in headers.items()
                   if k.lower() != 'content-encoding'} if hasattr(
                       headers, 'items') else {}
    if raw is None:
        shown = text or ''
        data_for_read = shown.encode('utf-8', 'surrogatepass')
    else:
        raw = bytes(raw)
        data, coding, decoded = raw, '', False
        dec = globals().get('decode_body')
        hdr_coding = _norm_coding(next(
            (v for k, v in headers.items() if k.lower() == 'content-encoding'),
            '') if hasattr(headers, 'items') else '')
        if not decompress_enabled() and hdr_coding:
            coding = hdr_coding                     # wire bytes shown as-is
            notes.append('%s · compressed bytes shown' % coding)
        else:
            if dec is not None:
                try:
                    data, coding, decoded = dec(raw, headers)
                except Exception:
                    data, coding, decoded = raw, '', False
            if coding and decoded:
                notes.append('decoded from %s' % coding)
            elif coding:
                notes.append('%s — not decodable, raw bytes shown' % coding)
        shown, binary = body_text(data, ctype)
        if binary:
            notes.append('binary · 1 byte per char')
        elif not text_decode_enabled() and any(b > 0x7f for b in data):
            shown, binary = data.decode('latin-1'), True
            notes.append('text not decoded · 1 byte per char')
    pics = globals().get('body_pictures', lambda t: t)
    source = pics(shown)                     # full, unformatted (send / Fuzzer)
    full_len = len(shown)
    if not isinstance(txt, EditText95) and full_len > BODY_DISPLAY_MAX:
        cut = 'showing first %d KB of %s' % (
            BODY_DISPLAY_MAX // 1024,
            body_size_label(len(data) if data is not None else full_len))
        notes.append(cut)
        shown = shown[:BODY_DISPLAY_MAX] + (
            '\n\n[… %s — Options ▸ Save %s body… writes all of it]'
            % (cut, _box_side(txt)))
    if getattr(txt, '_media_view', None) is not None:
        set_media_bytes(txt, data)
    txt._filling, txt._fill_binary, txt._fill_ctype = True, binary, ctype
    try:
        txt.set_content(shown)
    finally:
        txt._filling = txt._fill_binary = False
        txt._fill_ctype = ''
    pnote, pretty = getattr(txt, '_pretty_state', ('', False))
    if pnote:
        notes.append(pnote)
    try:
        rendered = txt.get('1.0', 'end-1c')
    except tk.TclError:
        rendered = None
    note = ' · '.join(notes)
    txt._body = {'data': data if raw is not None else data_for_read,
                 'binary': binary, 'ctype': ctype, 'rendered': rendered,
                 'pretty': pretty, 'note': note,
                 'wire': raw, 'coding': coding, 'decoded': decoded,
                 'compressed_view': bool(raw is not None and coding
                                         and not decoded),
                 'source': source}
    _body_note(txt, note)


def _norm_coding(c):
    return ', '.join(t.strip().lower() for t in (c or '').split(',')
                     if t.strip() and t.strip().lower() != 'identity')


def body_snapshot(txt):
    """What a body box holds, read on the UI thread: (fill state, box text).
    wire_from_snapshot / read_from_snapshot then work on it anywhere — e.g. a
    worker thread, so mapping a big edited pretty body doesn't stall the UI."""
    return (getattr(txt, '_body', None), txt.get('1.0', 'end-1c'),
            getattr(txt, '_set_src', None), getattr(txt, '_set_shown', None),
            getattr(txt, '_ent', None))


def wire_body(txt, headers=None) -> bytes:
    """The exact bytes to SEND for a body box (see wire_from_snapshot)."""
    return wire_from_snapshot(body_snapshot(txt), headers)


def wire_from_snapshot(snap, headers=None) -> bytes:
    """The exact bytes to SEND for a body_snapshot under `headers` (the
    message's current headers). Unedited, with the Content-Encoding it was
    filled with → the original wire bytes, byte for byte (pretty display or
    not). Otherwise the body bytes re-encoded with the current Content-Encoding
    (proxy.py's encode_body) unless they already decode as that coding; a
    coding this install can't produce → the bytes as they are. No Tk calls."""
    st, cur = snap[0], snap[1]
    if headers is None:
        coding = st['coding'] if st and st.get('decoded') else ''
    else:
        coding = next((v for k, v in headers.items()
                       if k.lower() == 'content-encoding'), '')
    coding = _norm_coding(coding)
    unedited = bool(st) and cur == st['rendered']
    if unedited and st.get('wire') is not None and \
            coding == _norm_coding(st.get('coding')):
        return st['wire']
    if st and st.get('compressed_view') and not unedited:
        return read_from_snapshot(snap)   # edited wire bytes (compressed view)
    if unedited and st.get('compressed_view') and st.get('wire') is not None:
        # the head's coding changed: start from the decoded body, not the wire
        dec = globals().get('decode_body')
        try:
            d, _c, ok = dec(st['wire'], {'Content-Encoding': st['coding']})
            data = d if ok else st['wire']
        except Exception:
            data = st['wire']
        if not coding:
            return data
        try:
            return globals()['encode_body'](data, coding)
        except Exception:
            return data
    data = read_from_snapshot(snap)
    if not coding:
        return data
    dec, enc = globals().get('decode_body'), globals().get('encode_body')
    try:
        if dec is not None and dec(data, {'Content-Encoding': coding})[2]:
            return data                       # already in that coding
        return enc(data, coding) if enc is not None else data
    except Exception:
        return data


def body_from_text(text, binary=False, headers=None) -> bytes:
    """Bytes for a body TEXT (an editor's or a Fuzzer template's): control
    pictures mark binary bytes (so does `binary`, the box's own flag); under a
    Content-Encoding header the text is sent as-is when it is still encoded,
    else re-encoded (helper._encode_for_header)."""
    plain = body_unpictures(text or '')
    binary = binary or plain != (text or '')
    ce = next((v for k, v in (headers or {}).items()
               if k.lower() == 'content-encoding'), '').strip().lower()
    if ce in ('', 'identity'):
        return body_bytes(plain, binary)
    return helper._encode_for_header(plain, body_bytes(plain, True), headers,
                                     ce, binary)


def body_is_binary(txt) -> bool:
    """Whether fill_body showed the box's bytes 1 byte → 1 char."""
    st = getattr(txt, '_body', None)
    return bool(st and st.get('binary'))


_UNFORMAT_REACH = 12        # formatter runs tried on each side of an edit
_UNFORMAT_SPLIT_MIN = 8     # an unchanged stretch with ≥ this many non-space
#                             chars separates two edit regions; shorter ones are
#                             part of one edit (so a paste is spliced whole)


def _unformat_edit(src, shown, edited, lang=None):
    """Apply the edits made to a PRETTY-PRINTED display (`shown` → `edited`) to
    the original text `src`, for sending. Guarantee: what the user sees is what
    is sent — every char they typed, pasted or deleted reaches the result
    verbatim — with the compact original layout kept where possible.

    Pretty-printing only changes whitespace, so `src` and `shown` align on their
    non-whitespace chars. Each changed region of the display (coarse: nearby
    changes merge) has its BOUNDARIES mapped onto `src` and its new text spliced
    in unchanged; untouched formatter whitespace is dropped. Then a SAFETY NET:
    the result must read the same as the edited view (_unformat_same: the
    formatter's view of both is equal, or — when the edited text can't be
    formatted — no whitespace that separates tokens / ends a // comment / ends a
    statement was lost). If not, formatter whitespace is kept progressively
    (next to the edits, the line breaks around them, the lines around them) and
    as a last resort the edited view text is returned verbatim. None when `src`
    and `shown` don't align (not a pretty pair)."""
    if edited == shown:
        return src
    s_nw = [m.start() for m in re.finditer(r'\S', src)]
    p_nw = [m.start() for m in re.finditer(r'\S', shown)]
    if len(s_nw) != len(p_nw) or ''.join(src.split()) != ''.join(shown.split()):
        return None
    if lang is None:
        lang = _unformat_lang(src, shown)

    # ── changed regions of the display: common prefix / suffix, then (when
    #    small enough) difflib, merging ops split by short unchanged stretches
    n = min(len(shown), len(edited))
    lo, hi = 0, n
    while lo < hi:                                  # longest common prefix
        mid = (lo + hi + 1) // 2
        if shown[:mid] == edited[:mid]:
            lo = mid
        else:
            hi = mid - 1
    pre = lo
    lo, hi = 0, n - pre
    while lo < hi:                                  # longest common suffix
        mid = (lo + hi + 1) // 2
        if shown[len(shown) - mid:] == edited[len(edited) - mid:]:
            lo = mid
        else:
            hi = mid - 1
    suf = lo
    a1, a2, b1, b2 = pre, len(shown) - suf, pre, len(edited) - suf
    ops = [[a1, a2, b1, b2]]
    if (a2 - a1) + (b2 - b1) <= 20000:
        import difflib
        sm = difflib.SequenceMatcher(None, shown[a1:a2], edited[b1:b2],
                                     autojunk=False)
        ops = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == 'equal':
                continue
            op = [a1 + i1, a1 + i2, b1 + j1, b1 + j2]
            if ops and len(''.join(shown[ops[-1][1]:op[0]].split())) \
                    < _UNFORMAT_SPLIT_MIN:
                ops[-1][1], ops[-1][3] = op[1], op[3]       # merge into previous
            else:
                ops.append(op)

    # ── whitespace runs of the display ↔ src (gap g sits before non-ws #g)
    def gap(g):
        """(display run a, b, src run sa, sb) of gap g (0 … len(p_nw))."""
        a = p_nw[g - 1] + 1 if g else 0
        b = p_nw[g] if g < len(p_nw) else len(shown)
        sa = s_nw[g - 1] + 1 if g else 0
        sb = s_nw[g] if g < len(s_nw) else len(src)
        return a, b, sa, sb

    def to_src(k):
        """Display boundary k → the matching boundary in src."""
        g = bisect.bisect_left(p_nw, k)             # non-ws chars before k
        a, b, sa, sb = gap(g)
        if k <= a:                                  # right after a token
            return sa
        if shown[a:b] == src[sa:sb]:
            return sa + (k - a)                     # same whitespace: exact
        return sb                                   # inside / end of formatter run

    def formatter_run(g):
        a, b, sa, sb = gap(g)
        return (a, b) if b > a and shown[a:b] != src[sa:sb] else None

    # A boundary cutting through the formatter's whitespace would split what
    # the user typed there: widen the region to the whole run (the text outside
    # a region is identical in shown and edited, so both sides widen alike).
    for op in ops:
        for side in (0, 1):
            k = op[side]
            if 0 < k < len(shown) and shown[k - 1].isspace() and shown[k].isspace():
                r = formatter_run(bisect.bisect_left(p_nw, k))
                if r:
                    if side == 0:
                        op[2] -= op[0] - r[0]
                        op[0] = r[0]
                    else:
                        op[3] += r[1] - op[1]
                        op[1] = r[1]

    def merge(oplist):
        """Union touching/overlapping regions (sorted by start). The merged
        region ends where the part reaching furthest in the display ends —
        in the edited text too (so a later, shrinking edit isn't overrun)."""
        out = []
        for op in sorted(oplist):
            if out and op[0] <= out[-1][1]:
                last = out[-1]
                if op[1] >= last[1]:          # op reaches furthest: its end
                    last[1], last[3] = op[1], op[3]
            else:
                out.append(list(op))
        return out
    ops = merge(ops)

    def build(keep_gaps):
        """Splice the ops (+ the display text of the kept formatter runs)."""
        extra = []
        for g in keep_gaps:
            r = formatter_run(g)
            if not r:
                continue
            a, b = r
            if any(o[0] < b and a < o[1] for o in ops):
                continue                            # already inside an edit
            d = sum((o[3] - o[2]) - (o[1] - o[0]) for o in ops if o[1] <= a)
            extra.append([a, b, a + d, b + d])
        out, last = [], 0
        for i1, i2, j1, j2 in merge(ops + extra):
            x1 = max(to_src(i1), last)
            x2 = max(to_src(i2), x1)
            out.append(src[last:x1])
            out.append(edited[j1:j2])               # the user's text, verbatim
            last = x2
        out.append(src[last:])
        return ''.join(out)

    def candidates():
        """Formatter gaps worth keeping, most likely first: next to each edit
        (right, left), the line breaks after / before it (a // comment the
        user created ends there), then the rest by distance."""
        order, seen = [], set()

        def add(g):
            if 0 <= g <= len(p_nw) and g not in seen and formatter_run(g):
                seen.add(g)
                order.append(g)
        spans = []
        for op in ops:
            g1 = bisect.bisect_left(p_nw, op[0])
            g2 = bisect.bisect_right(p_nw, op[1] - 1) if op[1] > op[0] else g1
            spans.append((g1, g2))
            add(g2)
            add(g1)
        for g1, g2 in spans:
            for step, start in ((1, g2 + 1), (-1, g1 - 1)):
                g = start
                while 0 <= g <= len(p_nw):
                    a, b, _sa, _sb = gap(g)
                    if '\n' in shown[a:b]:
                        add(g)
                        break
                    g += step
        for dist in range(1, _UNFORMAT_REACH + 1):
            for g1, g2 in spans:
                add(g2 + dist)
                add(g1 - dist)
        return order

    wire = build(())
    if _unformat_same(wire, edited, lang):
        return wire
    cands = candidates()
    keep = []
    for g in cands:                                 # grow until it reads right
        keep.append(g)
        wire = build(keep)
        if _unformat_same(wire, edited, lang):
            break
    else:
        keep = None
        # The edit changed how the rest reads (e.g. opened a <pre> or a comment
        # that now runs on): keep ALL formatter whitespace after the first
        # edit (the untouched prefix stays compact), then before the last.
        g_first = bisect.bisect_left(p_nw, ops[0][0]) if ops else 0
        g_last = bisect.bisect_right(p_nw, max(ops[-1][1] - 1, 0)) if ops else 0
        for trial in (range(g_first, len(p_nw) + 1), range(0, g_last + 1)):
            w = build(list(trial))
            if _unformat_same(w, edited, lang):
                return w
    if keep is not None:
        if len(src) <= 300_000:                     # then drop what wasn't needed
            for g in list(keep[:-1]):
                trial = [x for x in keep if x != g]
                w = build(trial)
                if _unformat_same(w, edited, lang):
                    keep, wire = trial, w
        return wire
    return edited                       # correctness beats compactness


def _unformat_lang(src, shown):
    """The pretty_format language that turned `src` into `shown` (or None)."""
    fmt = globals().get('pretty_format')
    if fmt is None:
        return None
    first = detect_lang('', src)
    for lang in [first] + [l for l in PRETTY_LANGS if l != first]:
        if lang in PRETTY_LANGS and fmt(src, lang) == shown:
            return lang
    return None


# two-char sequences that fuse into a different token when whitespace between
# them is dropped (operators, comment starts, CSS ::, markup <!, …)
_UNFORMAT_FUSE = {'++', '--', '//', '/*', '*/', '::', '==', '=>', '<=', '>=',
                  '!=', '&&', '||', '**', '<<', '>>', '->', '+=', '-=', '*=',
                  '/=', '%=', '&=', '|=', '^=', '..', '??', '?.', '<!', '!-',
                  '<?', '?>', '<%', '%>', '-]', ']>', '+-', '-+'}


def _unformat_wordish(c):
    return c.isalnum() or c in '_$@#\\'


def _unformat_same(wire, edited, lang):
    """Does `wire` read the same as the edited view? Same non-whitespace chars,
    and the formatter's view of both is identical — or, when the edited text
    can't be formatted, no significant whitespace was lost (_unformat_gaps_ok)."""
    if ''.join(wire.split()) != ''.join(edited.split()):
        return False
    fmt = globals().get('pretty_format')
    pe = fmt(edited, lang) if (fmt and lang) else None
    if pe is not None:
        return fmt(wire, lang) == pe
    return _unformat_gaps_ok(edited, wire)


_UNFORMAT_STR = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`')


def _unformat_line_comment(line):
    """Does this line hold an open line comment (// outside string literals,
    or an unclosed <!--)? Then the line break ending it is significant."""
    bare = _UNFORMAT_STR.sub('""', line)
    return bool(re.search(r'(?<![:\\])//', bare)) or \
        ('<!--' in bare and '-->' not in bare.split('<!--')[-1])


def _unformat_gaps_ok(edited, wire):
    """Conservative whitespace-significance check between two texts with the
    same non-whitespace chars. Whitespace may only shrink where it can't
    matter: never dropped between two word chars (tokens merge) or chars that
    fuse into another token (++, //, ::, … _UNFORMAT_FUSE), never a line break between a statement-ending
    and a statement-starting char turned into a space (ASI: `return\n1`), and
    never the line break ending a line that holds a // comment."""
    e_nw = [m.start() for m in re.finditer(r'\S', edited)]
    w_nw = [m.start() for m in re.finditer(r'\S', wire)]
    for g in range(1, len(e_nw)):
        ws_e = edited[e_nw[g - 1] + 1:e_nw[g]]
        ws_w = wire[w_nw[g - 1] + 1:w_nw[g]]
        if ws_e == ws_w:
            continue
        c1, c2 = edited[e_nw[g - 1]], edited[e_nw[g]]
        if ws_e and not ws_w and (
                (_unformat_wordish(c1) and _unformat_wordish(c2))
                or c1 + c2 in _UNFORMAT_FUSE):
            return False
        if '\n' in ws_e and '\n' not in ws_w:
            if (_unformat_wordish(c1) or c1 in ')]"\'`') and \
                    (_unformat_wordish(c2) or c2 in '([+-"\'`/'):
                return False
            line = edited[edited.rfind('\n', 0, e_nw[g - 1]) + 1:e_nw[g - 1] + 1]
            if _unformat_line_comment(line):
                return False
    return True


def _undecode(cur, ent):
    """An edited box text with its decoded HTML entities mapped back (the ones
    the user did not touch get their original form) — see _entity_display."""
    if not ent:
        return cur
    pre, dec, spans = ent
    try:
        return entity_undecode_edit(pre, dec, cur, spans)
    except Exception:
        return cur


def _edited_source(st, cur, ent=None):
    """The unformatted text an edited box stands for: the entity decoding undone
    (untouched references keep their original form), then the edit applied to
    the original layout when the box was pretty-printed, else the box text."""
    rendered = st.get('rendered') if st else None
    if ent and (rendered is None or rendered == ent[1]):
        cur, rendered = _undecode(cur, ent), ent[0]
    if st and st.get('pretty') and st.get('source') is not None \
            and rendered is not None:
        out = _unformat_edit(st['source'], rendered, cur)
        if out is not None:
            return out
    return cur


def body_source_text(txt) -> str:
    """The box's body as unformatted text (see source_from_snapshot)."""
    return source_from_snapshot(body_snapshot(txt))


def source_from_snapshot(snap) -> str:
    """A body_snapshot as unformatted text (control pictures for binary
    bytes): the original while unedited — never the pretty layout — else the
    edit applied to the original layout. For text templates (the Fuzzer's
    §markers§). No Tk calls."""
    st, cur, set_src, set_shown = snap[:4]
    ent = snap[4] if len(snap) > 4 else None
    if st and st.get('source') is not None:
        if cur == st['rendered']:
            return st['source']
        return _edited_source(st, cur, ent)
    if st is None and set_shown == cur and set_src is not None:
        return set_src                          # plain set_content, unedited
    return _undecode(cur, ent) if st is None else cur


def read_body(txt) -> bytes:
    """The exact bytes a body box stands for (see read_from_snapshot)."""
    return read_from_snapshot(body_snapshot(txt))


def read_from_snapshot(snap) -> bytes:
    """The exact bytes a body_snapshot stands for: fill_body's original bytes
    while unedited (even when the display was cut for size), else the edited
    text — applied to the original layout if it was pretty-printed — mapped
    back to bytes (body_bytes). No Tk calls."""
    st, cur = snap[0], snap[1]
    if st and st['data'] is not None and cur == st['rendered']:
        return st['data']
    text = _edited_source(st, cur, snap[4] if len(snap) > 4 else None)
    return body_bytes(body_unpictures(text), bool(st and st['binary']),
                      st['ctype'] if st else '')


# ─────────────────────────────────────────────
# Inline media — Options ▸ ☑ Show media (settings `show_media`, shared by the
# Proxy / Repeater / Fuzzer / History). When on, a media response (image, GIF,
# audio, video, incl. embedded data: URIs — see media.py) shows in the Response
# Body box instead of its raw text.
# ─────────────────────────────────────────────
_MEDIA_VIEWS = weakref.WeakSet()      # every live MediaView, refreshed on toggle


def show_media_enabled():
    """The persisted Show media toggle."""
    fn = globals().get('get_show_media')
    try:
        return bool(fn() if fn else load_settings().get('show_media', True))
    except Exception:
        return True


def toggle_show_media():
    """Flip Show media, persist it, and re-render every open media view."""
    on = not show_media_enabled()
    fn = globals().get('set_show_media')
    if fn is not None:
        fn(on)          # also updates the app's live settings dict
    else:
        s = load_settings()
        s['show_media'] = on
        save_settings(s)
    for v in list(_MEDIA_VIEWS):
        try:
            v.refresh()
        except tk.TclError:
            pass


def crlf_body_enabled():
    """The persisted 'force CRLF body' toggle (default False)."""
    fn = globals().get('get_crlf_body')
    try:
        return bool(fn() if fn else load_settings().get('crlf_body', False))
    except Exception:
        return False


def toggle_crlf_body():
    """Flip 'force CRLF body' and persist it."""
    on = not crlf_body_enabled()
    fn = globals().get('set_crlf_body')
    if fn is not None:
        fn(on)          # also updates the app's live settings dict
    else:
        s = load_settings()
        s['crlf_body'] = on
        save_settings(s)


_CRLF_LONE_LF = re.compile(rb'(?<!\r)\n')


def crlf_body_bytes(data, headers=None, body_binary=None, force=None):
    """Promote every lone '\\n' in a request/response body to '\\r\\n' when the
    'Send body as CRLF' toggle is on (`force`); otherwise return the body
    BYTE-FAITHFULLY (unchanged).

    Tk Text boxes hand their contents back LF-only, so a hand-built or pasted
    line-oriented body (multipart/form-data, manual chunked, SMTP-over-HTTP, …)
    loses the '\\r' the wire format needs between lines. Turning the toggle ON
    restores it. The toggle is the SOLE control: nothing is rewritten behind the
    user's back — not even multipart/form-data — so a request replayed from a
    capture goes back out exactly as recorded, and the user stays free to choose
    LF or CRLF (tick 'Send body as CRLF' when hand-crafting a multipart upload).
    Existing '\\r\\n' pairs are preserved, so promotion is idempotent.

    `headers` and `body_binary` are accepted for caller compatibility and no
    longer influence the result — the toggle alone decides."""
    if not data:
        return data
    raw = bytes(data)
    force = crlf_body_enabled() if force is None else bool(force)
    if not force:
        return raw
    return _CRLF_LONE_LF.sub(b'\r\n', raw)


def media_toggle_rows(crlf=True):
    """The '☑ Show media' Options ▾ row + the body-view rows (Decompress /
    Pretty-print bodies) + (when `crlf`) the '☑ Send body as CRLF' row, so every
    View section offers them all. The Node Inspector passes `crlf=False` — it is a
    read-only viewer, so the send-side CRLF toggle has nothing to act on there."""
    rows = mark_rows([('show_media', 'Show media')],
                     lambda _v: show_media_enabled(),
                     lambda _v: toggle_show_media()) + body_view_rows()
    if crlf:
        rows += mark_rows([('crlf_body', 'Send body as CRLF')],
                          lambda _v: crlf_body_enabled(),
                          lambda _v: toggle_crlf_body())
    return rows


from collections import OrderedDict

_PREVIEW_LOADING = object()           # MediaView._previews slot still decoding
_PREVIEW_CACHE = OrderedDict()        # content key → media_preview() dict | None
_PREVIEW_CACHE_MAX = 24


def _preview_key(it):
    data = it.get('data') or b''
    return (it.get('mime'), len(data), hash(bytes(data)))


def _preview_unlink(prev):
    if prev and prev.get('path'):
        try:
            os.unlink(prev['path'])
        except OSError:
            pass


def _preview_cache_put(key, prev):
    """Remember a decoded preview (LRU) and return the one to use. A key already
    decoded (two views racing on the same content) keeps its first preview — a
    player may be using its temp file — and the duplicate's file is dropped;
    evicted entries drop theirs (leftovers go with media.py's temp dir at exit)."""
    old = _PREVIEW_CACHE.get(key)
    if old and prev is not old:
        _preview_unlink(prev)
        prev = old
    _PREVIEW_CACHE[key] = prev
    _PREVIEW_CACHE.move_to_end(key)
    while len(_PREVIEW_CACHE) > _PREVIEW_CACHE_MAX:
        _preview_unlink(_PREVIEW_CACHE.popitem(last=False)[1])
    return prev


_UI_PHOTO_CLS = None
_UI_PHOTO_ORPHANS = []                # (tk, image name) freed off the UI thread


def _ui_photo(im):
    """ImageTk.PhotoImage whose finaliser never calls Tk off the main thread.
    Preview images sit in view↔player cycles, so a GC pass on ANY thread may
    free them, and PhotoImage.__del__ calling Tk from a worker thread blocks it
    (it hung a proxy worker). Off-thread, the Tk image is parked and deleted by
    the next _ui_photo() call on the UI thread."""
    global _UI_PHOTO_CLS
    if _UI_PHOTO_CLS is None:
        from PIL import ImageTk

        class _UiPhoto(ImageTk.PhotoImage):
            def __del__(self):
                if threading.current_thread() is threading.main_thread():
                    return super().__del__()
                ph = getattr(self, '_PhotoImage__photo', None)
                if ph is not None and ph.name:
                    _UI_PHOTO_ORPHANS.append((ph.tk, ph.name))
                    ph.name = None          # tkinter's own __del__ skips it too
        _UI_PHOTO_CLS = _UiPhoto
    while _UI_PHOTO_ORPHANS:
        interp, name = _UI_PHOTO_ORPHANS.pop()
        try:
            interp.call('image', 'delete', name)
        except Exception:
            pass
    return _UI_PHOTO_CLS(im)


def _fmt_secs(s):
    s = max(0, int(s or 0))
    return '%d:%02d' % (s // 60, s % 60)


class MediaView(tk.Frame):
    """Inline media viewer laid OVER a response-body text box (`place`d on the
    box's own frame). Shown only while Show media is on and the response is media
    (`detect_media`): every item gets a card (type, size, source) with an inline
    preview — still images scaled down; animated GIF/WebP, video and audio with a
    small player (■ ◀◀ ▶ ❚❚ ▶▶). Previews decode on a worker thread
    (`media_preview`, Pillow + the optional ffmpeg tools) and are cached by
    content; an item that can't be previewed keeps its text-only card. No bar
    or buttons over the box: Options ▸ Show media (global) is the only switch —
    off shows the byte-faithful text. The real body bytes come from
    `set_media_bytes(body_txt, data)` — without them media.py recovers what it can
    from the text (data: URIs always work)."""

    _PREVIEW_MULTI = (480, 270)    # preview box cap when the body has several items
    _PREVIEW_SINGLE = globals().get('MEDIA_PREVIEW_MAX', (640, 480))

    def __init__(self, body_txt, head_txt=None):
        host = body_txt.master
        super().__init__(host, bg=C['bg'])
        self.txt, self.head, self._host = body_txt, head_txt, host
        self._bytes = None
        self._shown = False
        self._items = []           # detect_media() dicts of the shown response
        self._previews = []        # per item: media_preview() dict | None | _PREVIEW_LOADING
        self._slots = []           # per item: (preview frame, facts label) of its card
        self._players = []         # live _MediaPlayer of the rendered cards
        self._gen = 0              # bumped per refresh — stale decode results are ignored
        self._results = queue.Queue()
        self._poll_job = None
        self._resize_job = None
        self._size = (0, 0)
        self._box = None

        well = tk.Frame(self, bg=C['window'], relief='sunken', bd=2)
        well.pack(fill='both', expand=True)
        self._cv = tk.Canvas(well, bg=C['window'], highlightthickness=0)
        vsb = tk.Scrollbar(well, orient='vertical', command=self._cv.yview)
        self._cv.config(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        self._cv.pack(side='left', fill='both', expand=True)
        self._inner = tk.Frame(self._cv, bg=C['window'])
        self._cv.create_window((0, 0), window=self._inner, anchor='nw')
        self._cv.bind('<Configure>', self._on_resize)
        self._wheel(self._cv)
        self.bind('<Destroy>', lambda e=None: (e is None or e.widget is self)
                  and self._on_destroy())

        _MEDIA_VIEWS.add(self)
        body_txt._media_view = self
        orig = body_txt.set_content

        def set_content(text, *a):
            orig(text, *a)
            self.refresh()
        body_txt.set_content = set_content

    # ── state ──
    def set_bytes(self, data):
        """The shown response's raw body bytes (None when unknown)."""
        self._bytes = data or None

    def refresh(self):
        """Re-evaluate the box: media cards (Options ▸ Show media on and the
        body has media) or the byte-faithful text."""
        self._stop_players()
        if not show_media_enabled():
            self._items = []
            return self._hide()
        self._items = items = self._detect()
        if not items:
            return self._hide()
        self._load_previews()
        self.place(x=0, y=0, relwidth=1, relheight=1)
        self.lift()
        self._shown = True
        self.update_idletasks()
        self._render()

    def _detect(self):
        """detect_media() items of the shown response ([] when none)."""
        fn = globals().get('detect_media')
        if fn is None:
            return []
        try:
            ctype = (_head_ctype(self.head.get('1.0', 'end-1c'))
                     if self.head is not None else '')
            return fn(ctype, self._bytes, self.txt.get('1.0', 'end-1c')) or []
        except Exception:
            return []

    def _hide(self):
        self._shown = False
        self.place_forget()

    # ── decoding (worker thread) ──
    def _load_previews(self):
        """Fill self._previews from the cache; decode the rest off the UI thread."""
        self._gen += 1
        gen, todo, self._previews = self._gen, [], []
        decode = globals().get('media_preview')
        for i, it in enumerate(self._items):
            key = _preview_key(it)
            if key in _PREVIEW_CACHE:
                _PREVIEW_CACHE.move_to_end(key)
                self._previews.append(_PREVIEW_CACHE[key])
            elif decode is None:
                self._previews.append(None)
            else:
                self._previews.append(_PREVIEW_LOADING)
                todo.append((i, key, it))
        if todo:
            threading.Thread(target=self._decode_worker, args=(gen, todo, decode),
                             daemon=True).start()
            if self._poll_job is None:
                self._poll_job = self.after(60, self._poll)

    def _decode_worker(self, gen, todo, decode):
        for i, key, it in todo:
            if gen != self._gen:
                return                          # a newer response is shown
            try:
                prev = decode(it)
            except Exception:
                prev = None
            self._results.put((gen, i, key, prev))

    def _poll(self):
        """UI thread: take finished decodes, fill their cards, poll on if needed."""
        self._poll_job = None
        while True:
            try:
                gen, i, key, prev = self._results.get_nowait()
            except queue.Empty:
                break
            prev = _preview_cache_put(key, prev)
            if gen == self._gen and i < len(self._previews):
                self._previews[i] = prev
                if self._shown and i < len(self._slots):
                    self._fill(i)
        if any(p is _PREVIEW_LOADING for p in self._previews):
            self._poll_job = self.after(60, self._poll)

    # ── rendering ──
    def _render(self):
        """(Re)build the item cards at the current box size."""
        self._stop_players()
        for w in self._inner.winfo_children():
            w.destroy()
        self._slots = []
        self._size = (self._cv.winfo_width(), self._cv.winfo_height())
        self._box = self._calc_box()
        for i, it in enumerate(self._items):
            self._card(it)
            self._fill(i)
        self._update_scroll()
        self._cv.yview_moveto(0)

    def _calc_box(self):
        """Preview box (w, h) for the current canvas size and item count."""
        cw, ch = self._cv.winfo_width(), self._cv.winfo_height()
        n = len(self._items)
        cap = self._PREVIEW_MULTI if n > 1 else self._PREVIEW_SINGLE
        return (max(40, min(cap[0], cw - 40)),
                cap[1] if n > 1 else max(60, min(cap[1], ch - 170)))

    def _update_scroll(self):
        self._inner.update_idletasks()
        self._cv.config(scrollregion=self._cv.bbox('all'))

    def _facts(self, it, prev=None):
        facts = ['Type: %s' % (it.get('mime') or '?'),
                 'Size: %s' % _fmt_bytes(len(it.get('data') or b''))]
        if prev and prev.get('size'):
            facts.append('Dimensions: %d×%d' % tuple(prev['size']))
        if prev and prev.get('type') == 'anim':
            facts.append('Frames: %d' % len(prev['frames']))
        dur = it.get('duration')
        if dur is None and prev and prev.get('type') in ('audio', 'video'):
            dur = prev.get('duration')
        if dur is not None:
            if dur < 60:
                facts.append('Duration: %.3g s' % dur)
            else:
                d = int(dur)
                facts.append('Duration: %d:%02d' % (d // 60, d % 60))
        if it.get('source') == 'data-uri':
            facts.append('Source: embedded data: URI')
        return '\n'.join(facts)

    def _card(self, it):
        """One item's card: title, facts, the preview slot, ▶ Open / Save as…."""
        kind = it.get('kind', 'media')
        icon = {'audio': '♪ Audio', 'video': '▶ Video',
                'gif': '▣ GIF'}.get(kind, '▣ ' + kind.title())
        card = tk.Frame(self._inner, bg=C['bg'], relief='raised', bd=2)
        card.pack(fill='x', padx=6, pady=(6, 0))
        tk.Label(card, text=icon, bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(fill='x', padx=8, pady=(6, 0))
        facts = tk.Label(card, text=self._facts(it), bg=C['bg'], font=C['font'],
                         justify='left', anchor='w')
        facts.pack(fill='x', padx=8, pady=4)
        slot = tk.Frame(card, bg=C['bg'])
        slot.pack(fill='x', padx=8)
        btns = tk.Frame(card, bg=C['bg'])
        btns.pack(fill='x', padx=8, pady=(4, 6))
        Btn(btns, text='▶ Open', padx=6,
            command=lambda: self._open(it)).pack(side='left')
        Btn(btns, text='Save as…', padx=6,
            command=lambda: self._save(it)).pack(side='left', padx=4)
        for w in (card, facts, slot, btns):
            self._wheel(w)
        self._slots.append((slot, facts))

    def _fill(self, i):
        """Put item i's preview (or a loading note) into its card's slot."""
        slot, facts = self._slots[i]
        for w in slot.winfo_children():
            w.destroy()
        prev = self._previews[i]
        if prev is _PREVIEW_LOADING:
            tk.Label(slot, text='Loading preview…', bg=C['bg'], fg=C['dark_shadow'],
                     font=C['font'], anchor='w').pack(anchor='w', pady=(0, 2))
        elif prev:
            facts.config(text=self._facts(self._items[i], prev))
            try:
                self._players.append(_MediaPlayer(self, slot, prev, self._box))
            except Exception:
                for w in slot.winfo_children():
                    w.destroy()
        else:
            why = media_preview_missing_tool(self._items[i])
            if why:
                tk.Label(slot, text=why, bg=C['bg'], fg=C['warn'], font=C['font'],
                         anchor='w', justify='left', wraplength=max(
                             120, self._box[0])).pack(anchor='w', pady=(0, 2))
        if self._shown:
            self._update_scroll()

    def _on_destroy(self):
        """Stop players and cancel queued jobs (a job outliving its widget can
        fire into a reused Tcl command name — see attach_syntax)."""
        self._stop_players()
        for name in ('_poll_job', '_resize_job'):
            job = getattr(self, name, None)
            if job is not None:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
                setattr(self, name, None)
        self._gen += 1                       # drop any in-flight decode results

    def _stop_players(self):
        for p in self._players:
            p.close()
        self._players = []

    def _on_resize(self, _e=None):
        if not self._shown:
            return
        if (self._cv.winfo_width(), self._cv.winfo_height()) == self._size:
            return
        if self._resize_job is not None:
            self.after_cancel(self._resize_job)

        def go():
            # Debounced: rescale the previews in place — cards and players (and
            # their position / playing state) survive any splitter drag.
            self._resize_job = None
            if not self._shown:
                return
            self._size = (self._cv.winfo_width(), self._cv.winfo_height())
            box = self._calc_box()
            if box == self._box:
                return
            self._box = box
            for p in self._players:
                p.rescale(box)
            self._update_scroll()
        self._resize_job = self.after(150, go)

    def _wheel(self, w):
        cv = self._cv
        w.bind('<MouseWheel>',
               lambda e: cv.yview_scroll(-1 if e.delta > 0 else 1, 'units'))
        w.bind('<Button-4>', lambda e: cv.yview_scroll(-1, 'units'))
        w.bind('<Button-5>', lambda e: cv.yview_scroll(1, 'units'))

    # ── actions ──
    def _open(self, it):
        """Open the item in the system's default viewer/player."""
        try:
            path = write_temp(it)
            ok = open_external(path)
        except Exception as e:
            messagebox.showerror('Open media', str(e), parent=self)
            return
        if not ok:
            messagebox.showinfo('Open media',
                                'No system player could be launched.\n'
                                'The file was saved to:\n%s' % path, parent=self)

    def _save(self, it):
        """Save the item's bytes to a user-chosen file."""
        ext = media_ext(it.get('mime', '')) if 'media_ext' in globals() else ''
        path = filedialog.asksaveasfilename(
            parent=self, title='Save media as', defaultextension=ext,
            initialfile='response' + (ext or ''))
        if not path:
            return
        try:
            with open(path, 'wb') as f:
                f.write(it.get('data') or b'')
        except Exception as e:
            messagebox.showerror('Save media', str(e), parent=self)


class _MediaPlayer:
    """A media card's inline preview + player row. Still images: just the scaled
    picture. Animations (GIF/WebP/APNG): the decoded frames on a looping timeline;
    ◀◀ / ▶▶ step one frame. Video: the poster, then frames streamed from an ffmpeg
    pipe (reader thread) at the wall-clock position, sound via ffplay. Audio: the
    waveform + ffplay. Video/audio ◀◀ / ▶▶ seek ∓5 s; ■ stops back to the start;
    clicking the progress bar seeks. Players stop when the card is re-rendered."""

    SEEK = 5.0

    def __init__(self, view, parent, prev, box):
        self.view, self.prev, self.type = view, prev, prev['type']
        self.frames = prev['frames']
        self.duration = prev.get('duration') or None
        self.pos, self.playing = 0.0, False
        self._pos0, self._t0 = 0.0, 0.0
        self._job = None
        self._procs = []
        self._stream = None            # token of the live video reader thread
        self._vq = None
        self._vk = 0                   # next streamed video frame index
        self._veof = False
        self._peek = False             # paused-seek: show one streamed frame, then stop
        self._photos = {}
        self._live = None              # PhotoImage of the shown streamed frame
        self._live_img = None          # …and its PIL image (re-fitted on resize)
        self.disp = self._fit(box)
        if self.type == 'anim':
            self._starts = [0.0]
            for d in prev['durations'][:-1]:
                self._starts.append(self._starts[-1] + d / 1000.0)
            self.duration = sum(prev['durations']) / 1000.0
        if self.type == 'video':
            self._fps = prev.get('fps') or 10
            self._vsize = self._even(self.disp)
            self._svsize = self._vsize      # frame size of the running stream
        self.lbl = None
        if self.frames:
            self.lbl = tk.Label(parent, image=self._photo(0), bg=C['window'],
                                relief='sunken', bd=1)
            self.lbl.pack(anchor='w')
            view._wheel(self.lbl)
        self.playable = bool(self.type == 'anim'
                         or (self.type == 'video' and media_tool('ffmpeg'))
                         or (self.type == 'audio' and media_tool('ffplay')))
        if not self.playable:
            if self.lbl is None:
                raise ValueError('nothing to show')
            return
        bar_w = max(self.disp[0], 120)
        self.prog = tk.Canvas(parent, width=bar_w, height=6, bg=C['window'],
                              highlightthickness=1,
                              highlightbackground=C['dark_shadow'], cursor='hand2')
        self.prog.pack(anchor='w', pady=(2, 0))
        self._bar = self.prog.create_rectangle(0, 0, 0, 8, fill=C['title_bg'],
                                               width=0)
        self.prog.bind('<Button-1>', self._click_seek)
        row = tk.Frame(parent, bg=C['bg'])
        row.pack(anchor='w', fill='x', pady=(2, 0))
        Btn(row, text='■', padx=4, command=self.stop).pack(side='left')
        Btn(row, text='◀◀', padx=4, command=lambda: self.seek(-1)).pack(side='left', padx=(2, 0))
        self._play_btn = Btn(row, text='▶', padx=6, command=self.play)
        self._play_btn.pack(side='left', padx=(2, 0))
        self._pause_btn = Btn(row, text='❚❚', padx=4, command=self.pause)
        self._pause_btn.pack(side='left', padx=(2, 0))
        Btn(row, text='▶▶', padx=4, command=lambda: self.seek(1)).pack(side='left', padx=(2, 0))
        self._time = tk.Label(row, text='', bg=C['bg'], font=C['font'], anchor='w')
        self._time.pack(side='left', padx=6)
        for w in (self.prog, row, self._time):
            view._wheel(w)
        self._show()
        self._sync_buttons()

    def _fit(self, box):
        """Display size of the preview inside box (w, h)."""
        bw, bh = box
        if not self.frames:
            return (bw, 0)
        w, h = self.frames[0].size
        if self.type == 'audio':
            return (bw, h)
        k = min(1.0, bw / max(1, w), bh / max(1, h))
        return (max(1, int(w * k)), max(1, int(h * k)))

    @staticmethod
    def _even(size):
        return (max(2, size[0] - size[0] % 2), max(2, size[1] - size[1] % 2))

    def rescale(self, box):
        """Refit the preview to a new box without touching playback state. A
        running video stream keeps its size (its frames are resized on show);
        the next play/seek streams at the new size."""
        disp = self._fit(box)
        if disp == self.disp:
            return
        self.disp = disp
        self._photos = {}
        try:
            if self.type == 'video':
                if not self.playing:
                    self._vsize = self._even(disp)
                if self._live_img is not None:
                    self._show_raw(None)          # current frame at the new size
                elif self.lbl is not None:
                    self.lbl.config(image=self._photo(0))
            elif self.lbl is not None:
                i = self._frame_at(self._now()) if self.type == 'anim' else 0
                self.lbl.config(image=self._photo(i))
            if self.playable:
                self.prog.config(width=max(self.disp[0], 120))
                self.prog.update_idletasks()
                self._show()
        except tk.TclError:
            pass

    # ── frames ──
    def _photo(self, i):
        """PhotoImage of decoded frame i at the display size (cached)."""
        ph = self._photos.get(i)
        if ph is None:
            from PIL import Image
            im = self.frames[i]
            if im.size != self.disp:
                im = im.resize(self.disp, Image.BILINEAR)
            ph = self._photos[i] = _ui_photo(im)
        return ph

    def _frame_at(self, pos):
        return max(0, bisect.bisect_right(self._starts, pos) - 1)

    def _now(self):
        if not self.playing:
            return self.pos
        p = self._pos0 + (time.monotonic() - self._t0)
        if self.type == 'anim' and self.duration:
            p %= self.duration
        return p

    # ── controls ──
    def play(self):
        if self.playing or not self.playable or self.view is None:
            return
        self._halt()
        if self.type != 'anim' and self.duration and self.pos >= self.duration - 0.05:
            self.pos = 0.0
        self.playing = True
        self._pos0, self._t0 = self.pos, time.monotonic()
        self._spawn(audio=True)
        self._sync_buttons()
        self._tick()

    def pause(self):
        if not self.playing:
            return
        self.pos = self._now()
        self.playing = False
        self._halt()
        self._show()
        self._sync_buttons()

    def stop(self):
        self.playing = False
        self._halt()
        self.pos = 0.0
        if self.type == 'video' and self.lbl is not None:
            self._live_img = None
            self.lbl.config(image=self._photo(0))     # back to the poster
        self._show()
        self._sync_buttons()

    def seek(self, direction):
        """Step one frame (animations) or ∓/± SEEK seconds."""
        if self.type == 'anim':
            n = len(self.frames)
            i = (self._frame_at(self._now()) + direction) % n
            self._jump(self._starts[i])
        else:
            p = self._now() + direction * self.SEEK
            if self.duration:
                p = min(p, self.duration)
            self._jump(max(0.0, p))

    def _click_seek(self, e):
        if not self.duration:
            return
        w = max(1, self.prog.winfo_width())
        self._jump(max(0.0, min(1.0, e.x / w)) * self.duration)

    def _jump(self, pos):
        if self.view is None:
            return
        was = self.playing
        self.playing = False
        self._halt()
        self.pos = pos
        if was:
            self.play()
            return
        if self.type == 'video':
            if pos <= 0:
                self._live_img = None
                self.lbl.config(image=self._photo(0))
            else:                         # paused: fetch the frame at `pos`
                self._peek = True
                self._pos0, self._t0 = pos, time.monotonic()
                self._spawn(audio=False)
                self._job = self.view.after(30, self._tick)
        self._show()

    def close(self):
        """Stop playback, release processes and drop the PhotoImages HERE (UI
        thread): left in the view↔player cycle, they'd be freed by a GC pass on
        whatever thread runs it, and PhotoImage.__del__ calling Tk from a worker
        thread can block that thread (seen hanging a proxy worker)."""
        self.playing = False
        self._halt()
        self._photos = {}
        self._live = self._live_img = None
        self.view = None

    # ── engine ──
    def _spawn(self, audio):
        """Start the ffmpeg frame stream (video) and/or ffplay (sound) at pos."""
        path = self.prev.get('path')
        if not path:
            return
        kw = {'stdin': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
        if self.type == 'video':
            argv = media_video_argv(path, self.pos, self._vsize, self._fps)
            if argv:
                try:
                    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, **kw)
                except Exception:
                    proc = None
                if proc is not None:
                    self._procs.append(proc)
                    self._vq, self._vk, self._veof = queue.Queue(maxsize=24), 0, False
                    self._stream = token = object()
                    self._svsize = self._vsize     # this stream's frame size
                    nbytes = self._vsize[0] * self._vsize[1] * 3
                    threading.Thread(target=self._reader,
                                     args=(proc, self._vq, nbytes, token),
                                     daemon=True).start()
        if audio and (self.type == 'audio' or self.prev.get('has_audio')):
            argv = media_audio_argv(path, self.pos)
            if argv:
                try:
                    self._procs.append(subprocess.Popen(
                        argv, stdout=subprocess.DEVNULL, **kw))
                except Exception:
                    pass

    def _reader(self, proc, q, nbytes, token):
        """Worker: raw RGB frames from ffmpeg's stdout into q (None = end)."""
        try:
            while self._stream is token:
                buf = proc.stdout.read(nbytes)
                if not buf or len(buf) < nbytes:
                    break
                while self._stream is token:
                    try:
                        q.put(buf, timeout=0.2)
                        break
                    except queue.Full:
                        pass
        except Exception:
            pass
        try:
            q.put_nowait(None)
        except queue.Full:
            pass

    def _halt(self):
        if self._job is not None and self.view is not None:
            try:
                self.view.after_cancel(self._job)
            except Exception:
                pass
            self._job = None
        self._stream = None
        self._peek = False
        for p in self._procs:
            try:
                p.kill()
            except Exception:
                pass
            threading.Thread(target=self._reap, args=(p,), daemon=True).start()
        self._procs = []

    @staticmethod
    def _reap(proc):
        """Worker: wait for a killed process, then close its pipes."""
        try:
            proc.wait(timeout=10)
        except Exception:
            pass
        for f in (proc.stdin, proc.stdout, proc.stderr):
            if f is not None:
                try:
                    f.close()
                except Exception:
                    pass

    def _tick(self):
        self._job = None
        if self.view is None:
            return
        if self._peek:
            return self._tick_peek()
        if not self.playing:
            return
        pos = self._now()
        if self.type == 'anim':
            i = self._frame_at(pos)
            nxt = self._starts[i + 1] if i + 1 < len(self._starts) else self.duration
            delay = max(10, int((nxt - pos) * 1000))
        else:
            ended = bool(self.duration) and pos >= self.duration
            if self.type == 'video':
                self._pull_video(pos)
                if self._veof and pos >= self._pos0 + self._vk / self._fps:
                    ended = True
            elif not self.duration and self._procs and \
                    all(p.poll() is not None for p in self._procs):
                ended = True
            if ended:
                self.playing = False
                self._halt()
                self.pos = self.duration or pos
                self._show()
                self._sync_buttons()
                return
            delay = max(15, int(1000 / self._fps)) if self.type == 'video' else 100
        self._show(pos)
        self._job = self.view.after(delay, self._tick)

    def _pull_video(self, pos):
        """Show the newest streamed frame due at `pos`."""
        target = int((pos - self._pos0) * self._fps)
        last = None
        while self._vk <= target and not self._veof:
            try:
                buf = self._vq.get_nowait()
            except queue.Empty:
                break
            if buf is None:
                self._veof = True
                break
            self._vk += 1
            last = buf
        if last is not None:
            self._show_raw(last)

    def _tick_peek(self):
        try:
            buf = self._vq.get_nowait() if self._vq is not None else None
            got = True
        except queue.Empty:
            got = False
        if got:
            if buf is not None:
                self._show_raw(buf)
            self._halt()
            return
        if time.monotonic() - self._t0 > 5:
            self._halt()
            return
        self._job = self.view.after(30, self._tick)

    def _show_raw(self, buf):
        """Show a streamed RGB frame (None = re-show the last one), fitted to disp."""
        from PIL import Image
        try:
            if buf is not None:
                self._live_img = Image.frombytes('RGB', self._svsize, buf)
            im = self._live_img
            if im.size != self.disp:
                im = im.resize(self.disp, Image.BILINEAR)
            ph = _ui_photo(im)
            self.lbl.config(image=ph)
            self._live = ph               # keep a reference
        except Exception:
            pass

    def _show(self, pos=None):
        """Paint the position: animation frame, time label, progress bar."""
        if not self.playable:
            return
        pos = self._now() if pos is None else pos
        try:
            if self.type == 'anim':
                i = self._frame_at(pos)
                self.lbl.config(image=self._photo(i))
                self._time.config(text='frame %d/%d' % (i + 1, len(self.frames)))
            else:
                self._time.config(text='%s / %s' % (
                    _fmt_secs(pos), _fmt_secs(self.duration) if self.duration else '?'))
            frac = min(1.0, pos / self.duration) if self.duration else 0.0
            self.prog.coords(self._bar, 0, 0,
                             int(frac * max(1, self.prog.winfo_width())), 8)
        except tk.TclError:
            self.close()

    def _sync_buttons(self):
        try:
            self._play_btn.config(state='disabled' if self.playing else 'normal')
            self._pause_btn.config(state='normal' if self.playing else 'disabled')
        except (tk.TclError, AttributeError):
            pass


def attach_media_view(body_txt, head_txt=None):
    """Give a response-body box an inline MediaView (see MediaView)."""
    return MediaView(body_txt, head_txt)


def set_media_bytes(body_txt, data):
    """Hand a body box's MediaView the shown response's raw bytes — call it BEFORE
    setting the box's text (setting the text re-renders). No-op without a view."""
    v = getattr(body_txt, '_media_view', None)
    if v is not None:
        v.set_bytes(data)


def _fmt_bytes(n):
    for unit in ('B', 'KB', 'MB'):
        if n < 1024 or unit == 'MB':
            return ('%d %s' % (n, unit)) if unit == 'B' else ('%.1f %s' % (n, unit))
        n /= 1024.0


