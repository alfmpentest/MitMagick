# Backend contracts — ZAP-parity workstream

Owner: `backend-developer`. These are the shared, JSON-round-trippable shapes and
callable names the backend publishes for frontend (dialogs/widgets) and QA (unit
tests). All live in `mitmagick/model.py` + `mitmagick/settings.py` and are reachable
as `mitmagick.<Name>` after `import mitmagick`.

**Status:** Phase 1 LANDED (model + SQLite store), import side-effect-free, all
shapes unit-tested. Features 1–8 build on these.

---

## 0. Import safety (Q-IMP-1)

`import mitmagick` is **side-effect-free**: no Tk root, no network, no mainloop at
import time (verified: `tkinter._default_root is None` after import). Every piece
of Phase-1 logic operates on plain data — no live Tk widgets required to test.

Callable now (all on plain data):
- `blank_credential(type='none') -> dict`, `normalize_credential(d) -> dict`
- `blank_session_config() -> dict`
- `User(name, credentials, enabled, id)`, `.to_dict()/.from_dict(d)`
- `Context(name, include_regex, exclude_regex, auth, session, users, id)`,
  `.in_scope(url) -> bool`, `.user(id)`, `.to_dict()/.from_dict(d)`
- `ReplacerRule(target, match, replacement, is_regex, url_regex, description, enabled, id)`,
  `.to_dict()/.from_dict(d)`
- `BreakpointRule(on, url_regex, method, header_regex, body_regex, enabled, id)`,
  `.matches(phase, url, method, raw_headers, body) -> bool`, `.to_dict()/.from_dict(d)`
- `blank_annotation() -> dict`, `annotation_of(rec) -> dict`
- `SessionStore(path=None)` — see §4

---

## 1. Credential dict (Auth) — discriminator is `type` (NOT `scheme`)

Backward-compatible with the existing `AuthDialog._TYPES` and
`scan._auth_mutations()`. The 6 original types are unchanged; **ntlm** and **mtls**
are new. `blank_credential(t)` returns a dict with `type` + every field key empty.

| `type`   | fields the UI shows / layer reads                          | status |
|----------|------------------------------------------------------------|--------|
| `none`   | —                                                          | exists |
| `bearer` | `token`                                                    | exists |
| `basic`  | `username`, `password`                                     | exists |
| `form`   | `username`, `password` (browser login, no header inject)   | exists |
| `apikey` | `key`, `header` (header name, default `X-API-Key`)         | exists |
| `header` | `name`, `value`                                            | exists |
| `cookie` | `cookie` (raw Cookie string)                               | exists |
| `ntlm`   | `domain`, `username`, `password`                           | **new** |
| `mtls`   | `cert_path`, `key_path`, `key_password`, `ca_path`         | **new** |

Source of truth: `mitmagick.CREDENTIAL_TYPES`, `mitmagick.CREDENTIAL_FIELDS`.
`normalize_credential()` also accepts a legacy `scheme` key and maps it to `type`.

**Frontend:** add two rows to `AuthDialog._TYPES`:
```python
('ntlm', 'NTLM (Windows)', [('domain','Domain',False),
                            ('username','Username',False),
                            ('password','Password',True)]),
('mtls', 'Client cert (mTLS)', [('cert_path','Client cert (PEM)',False),
                                ('key_path','Private key (PEM)',False),
                                ('key_password','Key passphrase',True),
                                ('ca_path','CA bundle (optional)',False)]),
```
Backend extends `scan._auth_mutations()` (feature #8) to honour them; mTLS also
needs cert/key passed to the request transport (handled backend-side).

## 2. Context / User / session-management

```python
Context.to_dict() -> {
    'id': str, 'name': str,
    'include_regex': [str], 'exclude_regex': [str],   # OR-ed; exclude wins
    'auth': <credential dict §1>,
    'session': <session config §2a>,
    'users': [ User.to_dict(), ... ],
}
User.to_dict() -> {'id': str, 'name': str, 'enabled': bool,
                   'credentials': <credential dict §1>}
```
`Context.in_scope(url)`: empty include list = everything in scope; any exclude
match wins. `id` is uuid4 hex (stable; selectors send it back).

### 2a. session config — `blank_session_config()`
```python
{'method': 'cookie'|'header'|'http-auth',
 'session_tokens': [str],   # cookie/param names carrying the session
 'csrf_fields': [str],      # anti-CSRF token names to detect + auto-refresh (feat #7)
 'csrf_in': 'body'|'header'|'both'}
```

## 3. History annotation (feature #5)

Three extra keys merged onto each history record dict (records stay flat dicts —
see `proxy.py record_flow`): `tags: [str]`, `note: str`, `flag: str`.
`flag` ∈ `mitmagick.HISTORY_FLAGS` = `('', 'red','orange','yellow','green','blue','purple')`.
Helpers: `blank_annotation()`, `annotation_of(rec)`.

## 4. SQLite session store (Q-DB-1)

- **Location:** `~/.mitmagick/session.db` (`mitmagick.SESSION_DB_FILE`), alongside
  `settings.json`. WAL mode, autosave on every change.
- **Migrations:** `PRAGMA user_version`, stamped to `SessionStore.SCHEMA_VERSION`
  (currently 1). `_migrate()` runs ordered steps for future bumps.
- **JSON export/import stays a fully independent parallel path** —
  `store.export_json()` / `store.import_json(d, replace=True)` round-trip the same
  content; the legacy JSON format keeps working (regression-guarded).

API: `put_history(rec)`, `update_annotation(id, ann)`, `delete_history(id)`,
`clear_history()`, `load_history()`; `put_node/delete_node/clear_nodes/load_nodes`;
`put_context/delete_context/load_contexts`; `put_replacer/.../load_replacer`;
`put_breakpoint/.../load_breakpoints`; `set_meta/get_meta`; `load_all()`;
`snapshot(dest_path)` (online backup = "Save As"); `export_json()/import_json()`;
`open()/close()`.

## 5. WS/SSE replay semantics (QA Q)

Replay/fuzz of a WebSocket frame or SSE event opens a **new** connection rather
than reusing the live stream — deterministic, no coupling to an in-flight socket.
(To be implemented in feature #1.)

## 6. app.py callback names for frontend selectors (proposed, confirm)

- `app.list_contexts() -> [ {'id','name'} ]`
- `app.list_users(context_id) -> [ {'id','name','enabled'} ]`
- `app.on_context_selected(context_id)`
- `app.on_force_user_selected(user_id)`

## HUD proxy-wiring — LANDED

- `_process` serves any `/__mitmagick__/` request locally (never forwarded/scope-gated):
  `/__mitmagick__/hud/action` POST → `hud_handle_action(json)` → JSON reply;
  `/__mitmagick__/<asset>` → `hud_asset(rel)` → bytes or 404.
- `_inject_hud(flow)` inserts `hud_script_tag(flow_id, info)` before `</body>` on
  `text/html` responses (appended if no `</body>`).
- `app.hud_dispatch(action, flow_id, flag) -> (ok, msg)` (send_to_repeater/
  send_to_fuzzer/flag; marshals onto the Tk thread); `hud_bind_app(self)` at startup.
- BONUS FIX: plain-HTTP POST bodies were double-read (`handle()` consumed the body,
  then `_serve_plain` re-read it) — `handle()` now passes the parsed body through.
  Fixes HUD action POSTs over http and any plain-HTTP request with a body.

## 7. HUD injection contract (with frontend) — AGREED

- Path prefix `/__mitmagick__/`. Backend (proxy) owns response rewriting.
- hud.py exposes: `hud_script_tag()`, `hud_asset(path)->(bytes,ctype)`,
  `hud_handle_action(payload)->{'ok','msg'}`, `hud_bind_app(app)`.
- proxy injects `hud_script_tag()` before `</body>` on text/html; serves
  `/__mitmagick__/<asset>`; routes `/__mitmagick__/hud/action` POST →
  `hud_handle_action`. Action payload: `{'action':'send_to_repeater'|'send_to_fuzzer'|'flag','flow_id':int,'flag':str}`.
- app.py exposes `app.hud_dispatch(action, flow_id, flag)->(ok,msg)` (thread-safe;
  marshals onto Tk thread); calls `hud_bind_app(self)` at startup.

---

## FEATURE #2 — Conditional breakpoints (LANDED)

Replaces all-or-nothing intercept. Master intercept toggle still gates whether
interception happens; when ON:
- **no enabled breakpoint rules** → break on everything (legacy behaviour),
- **enabled rules present** → break only on a matching flow.

- `mitmagick.BreakpointRule.matches(phase, url, method, raw_headers, body)->bool`
  (pure; QA-tested). `raw_headers` is a `Name: value\n…` block —
  `mitmagick._raw_header_block(headers_dict)` builds it.
- Controller: `proxy.set_breakpoints(rules)`, `proxy._should_break(flow, phase)`.
- App handler frontend calls from the Breakpoint dialog:
  `app.set_breakpoints(list_of_BreakpointRule)` — pushes to the live proxy AND
  persists the whole set to the session store.

## FEATURE #3 — Replacer (LANDED)

Global auto-rewrite of first line / headers / body on every relayed message,
request side before the intercept gate, response side after upstream.

- Pure engine (QA-testable):
  `mitmagick.apply_replacers(rules, phase, url, firstline, headers, body)
  -> (firstline, headers, body, applied_count)`. `phase` ∈ 'request'|'response';
  header rules match on NAME (empty replacement deletes, non-empty sets/adds);
  body/first-line rules do literal or regex substitution; `url_regex` gates per
  rule; inputs are not mutated.
- Controller: `proxy.set_replacer_rules(rules)`, `proxy.apply_replacer(flow, phase)`.
- App handler frontend calls from the Replacer dialog:
  `app.set_replacer_rules(list_of_ReplacerRule)` — live + persisted.

## App-side management handlers (LANDED, frontend calls these)

- `app.list_contexts()->[{'id','name'}]`, `app.list_users(ctx_id)->[{'id','name','enabled'}]`
- `app.active_context()->Context|None`, `app.forced_user()->User|None`
- `app.on_context_selected(ctx_id|'')`, `app.on_force_user_selected(user_id|None)`
- `app.save_context(ctx)`, `app.delete_context(ctx_id)`
- `app.set_replacer_rules(rules)`, `app.set_breakpoints(rules)`
- `app.annotate_history(rec_id, {'tags','note','flag'})` — persist a history annotation
- `app.import_har(path=None)` — load a .har into history + graph (feature #4)

## FEATURE #4 — HAR import (LANDED)

- Pure parser: `mitmagick.parse_har(data) -> list[record]` (data = HAR dict or JSON
  text/bytes). Records match the proxy history shape (int id, source='proxy',
  annotation keys), no-URL entries skipped, status 0→None, Host synthesized.
- App loader: `app.import_har(path=None)` (prompts for a file if no path). Frontend
  adds a menu item calling it.

## FEATURE #5 — History backend + popup (LANDED)

Pure, QA-testable (`mitmagick.<name>`):
- `history_matches_filter(rec, method, status, tag, note, url_regex) -> bool`
- `history_filter(records, method, status, tag, note, url_regex) -> list`
  (method/status accept comma lists; status supports '2xx'/'4xx' classes)
- `history_search(records, query, is_regex=True) -> list` (full-text over req+resp
  headers AND bodies; bad regex → []), `history_search_haystack(rec) -> str`
- `history_diff(rec_a, rec_b, which='request'|'response') -> list[str]`

Popup (proxy.py, self-contained): filter bar, regex search, per-row tags/notes/flags
editor, 2-row compare (HistoryDiffDialog). Persists via
`app.annotate_history` / `app._delete_history` / `app._clear_history`.

NOTE: `ProxyCA` is now lazy — constructing `InterceptProxy(port=0)` has no disk
side effect; the CA loads on first `.available()`/`.context_for()`/listener start.

## FEATURE #6 — Metadata-driven discovery (LANDED)

Pure parsers (`mitmagick.<name>`), feeding crawl seeds:
- `parse_robots(text) -> {'paths':[...], 'sitemaps':[...]}`
- `parse_sitemap(xml_str_or_bytes) -> {'locs':[...], 'is_index':bool}` (gzip bytes OK)
- `parse_git_config(text) -> [remote urls]`
- `parse_git_index(bytes) -> [tracked paths]` (DIRC v2/3/4; [] on malformed)
- `parse_svn_entries(text) -> [child names]` (old \x0c format)
Scanner miners (`_mine_robots/_mine_sitemap/_mine_git_config/_mine_git_index/
_mine_svn_entries`) call these; `/.git/config`, `/.git/index` added to COMMON_FILES.

## FEATURE #1 — WebSocket + SSE (LANDED, full scope incl. live-frame intercept)

Pure codec (`mitmagick.<name>`):
- `ws_decode_frame(bytes) -> (frame|None, consumed)`, `ws_encode_frame(payload, opcode, fin, mask, mask_key)`, `ws_iter_frames(buf) -> (frames, leftover)`, `ws_opcode_name`, `WS_OPCODES`
- `parse_sse(text) -> [{'event','data','id','retry'}]`, `sse_iter_events(buf) -> (events, leftover)`
- `ws_should_break(breakpoints, direction, url, frame) -> bool` (NO legacy break-all; direction '→'=request/'←'=response)
- `bytes_to_hex(b) -> str`, `hex_to_bytes(s) -> bytes` (binary-frame editor; QA-testable)
- `ws_replay(url, frames, extra_headers=None, timeout=10, max_recv=16) -> [server frames]` (new connection)

Proxy tunnel (regression-isolated — only triggers on `Upgrade: websocket` / SSE on
`Accept: text/event-stream`; CONNECT/blind-tunnel untouched; un-ruled frames pass
through as raw bytes preserving RSV/extension bits). Controller gate:
`InterceptProxy.intercept_ws_frame(direction, url, frame, payload) -> (action, bytes)`,
`.resolve_ws(action, payload=None)` (action 'forward'|'drop'|'forward_all'),
`set_breakpoints` reused for WS. UI: `WSInterceptDialog` (proxy.py) composes
frontend's `WSFrameEditor` (widgets.py); app hook `app._ws_trap_show(trap)`.
WS frames + SSE events are recorded into history via `app._proxy_ws(meta)`.

## FEATURE #7 — Anti-CSRF handling (LANDED)

Pure (`mitmagick.<name>`): `find_csrf_tokens(html, field_names=()) -> {name:value}`
(inputs must be quoted attrs — matches Django/Rails/ASP.NET), `csrf_body_has_token(body, field_names=()) -> bool`, `csrf_refresh_body(body, tokens) -> body`.
Integration: `send_raw_request(raw, base_url, timeout=15, csrf=None, auth=None)` — when
csrf={'fields':[...], 'source_url'?} and body carries a token, GETs a fresh token
and substitutes. Provider hook (set_history_sink-style, in helpers.py):
`set_csrf_config_provider(fn)` / `get_csrf_config()`; app registers
`app.active_csrf_config`. Repeater/Fuzzer toggle passes `csrf=get_csrf_config()`.

## FEATURE #9 injection — Forced-user/Context credential on the wire (LANDED)

Closes the gap where selecting a Force-User changed state but shaped no traffic.
THE pure decision (QA-testable, single source of truth):
  `mitmagick.forced_auth_for(context, forced_user, url, host_cred=None) -> (headers: dict, transport_kwargs: dict)`
  - precedence: explicit `host_cred` (auth-scan prompt) > forced user's creds
    (enabled + real type) > context's own auth; all gated by `context.in_scope(url)`
  - returns ({}, {}) when nothing applies → byte-for-byte no-op (today's behaviour)
  - cookie-type folds into a 'Cookie' header (caller MERGES); NTLM/mTLS → transport_kwargs
  - helpers: `select_context_credential(...)`, `apply_credential(cred) -> {headers,cookie,request_kwargs}`
Applied by:
  - proxy relay `_send_upstream` via `controller.auth_provider(url)` (app sets
    `proxy.auth_provider = app.forced_auth`); merges headers (Cookie-aware) +
    splats transport_kwargs into requests.
  - scanner `_auth_for(url)` → `select_context_credential(self.context, self.forced_user,
    url, host_cred=prompt)`; `_replay` already applies it via `_auth_mutations` +
    `auth_requests_kwargs`. `scan(context=, forced_user=)` seeded by the app at
    scan start (primary + subdomain scans).

## FEATURE #8 — NTLM + mTLS auth (LANDED)

Pure mapper: `mitmagick.auth_requests_kwargs(cred) -> requests kwargs`
- ntlm → {'auth': HttpNtlmAuth(DOMAIN\\user, pw)} iff `REQUESTS_NTLM_AVAILABLE`,
  else {'_auth_error': 'requires requests_ntlm'} (graceful; caller logs + proceeds)
- mtls → {'cert': cert_or_(cert,key)[, 'verify': ca_path]}; encrypted-key → '_auth_warn'
- the 6 header-based types → {} (handled by `_auth_mutations`)
`_clean_auth_kwargs(kw)` strips '_auth*' diagnostics. Wired into `scan._replay`
(authenticated-scan send) and `send_raw_request(..., auth=cred)`. Flag
`REQUESTS_NTLM_AVAILABLE` in deps.py; `requests-ntlm` added to requirements.txt
(optional/commented). Credential dict (type-keyed) gained ntlm/mtls per §1.

---

## FEATURE — Intercepted media + ZAP-style syntax highlighting (LANDED, backend)

Pure, Tk-free modules `mitmagick/media.py` and `mitmagick/syntax.py` (in `_MODULES`
right after `model`). Everything is reachable as `mitmagick.<Name>`.

### media.py
| API | Contract |
|---|---|
| `MEDIA_MAX_BYTES` | `25*1024*1024`. Larger bodies are never kept in records. |
| `MEDIA_DIR` | `~/.mitmagick/media`, where `write_temp` writes. Patch it in tests. |
| `detect_media(ctype, body_bytes, body_text=None) -> list[dict]` | Items `{kind: 'image'\|'gif'\|'audio'\|'video', mime, label, data: bytes, source: 'body'\|'data-uri', duration: float\|None}` (`duration` comes from `media_duration`). The body counts as media when its magic bytes are recognised (these WIN over a wrong ctype) or, failing that, when ctype is `image/ audio/ video/`. With `body_bytes=None` and a media ctype, the bytes are recovered from `body_text` via latin-1. Also returns each `data:(image\|audio\|video)/x[;k=v];base64,…` URI found in `body_text` (or in the body decoded as UTF-8 when no text is given and the body is not binary media; SVG bodies are scanned too). Non-base64 SVG URIs (`data:image/svg+xml,%3Csvg…` percent-encoded, or `;utf8,<svg…</svg>` literal) are detected and url-decoded as well. Each data-URI item is capped at `MEDIA_MAX_BYTES`. A media ctype whose body clearly starts as text (`<!doctype html`, `<html`, `<head`, `<body`, `{`, `[`, `<?php`) is NOT media. Non-media gives `[]`. |
| `sniff_mime(data) -> str` | Magic bytes → mime, or `''`. Covers PNG, JPEG, GIF87a/89a, BMP, ICO, TIFF, WEBP, AVIF, SVG; MP3 (ID3 + frame sync), AAC/ADTS, OGG/Opus/Theora, WAV, FLAC, MIDI; MP4/M4A/MOV/3GP (ftyp brands), WEBM/MKV (EBML), AVI, MPEG-PS. |
| `media_kind(mime) -> str` | `'gif'` for image/gif, otherwise the image/audio/video family, else `''`. |
| `media_ext(mime) -> str` | `'.png'`, `'.mp3'`, … Falls back to `'.bin'`. |
| `is_media(ctype, body_bytes, body_text=None) -> bool` | Is the body itself media? |
| `media_duration(mime, data) -> float\|None` | Seconds, rounded to ms. WAV: exact (`data` chunk size ÷ `fmt` byte rate). MP3: exact when a Xing/Info frame count exists (VBR), else a CBR estimate from the first frame's bitrate (ID3v2 skipped). None for other formats or bad data. |
| `media_record_fields(ctype, body_bytes) -> dict` | `{'resp_bytes': bytes}` when media and ≤ cap, else `{}`. |
| `write_temp(item)` / `write_temp(data, mime) -> str` | Writes to `MEDIA_DIR/media-<rand><ext>`, falling back to tempdir. |
| `open_external(path) -> bool` | Non-blocking. WSL: `Popen(['wslview'])`, else `explorer.exe <wslpath -w>`; Linux: `Popen(['xdg-open'])`; macOS: `Popen(['open'])`. (MitMagick is Linux + WSL only; there's no native-Windows branch.) |
| `media_pack(obj)` / `media_unpack(obj)` | Recursive bytes ⇄ `{'__b64__': '<b64>'}` for JSON. |

### Raw media bytes in records
- History record key `resp_bytes` (bytes) is present **only** for media responses (≤ 25 MB). Read it with `rec.get('resp_bytes')`.
- `ProxyFlow.resp_ctype` (property) and `ProxyFlow.media_fields() -> dict` let the record builders do `rec.update(flow.media_fields())`. The record dicts are built in ProxyPanel.record_flow/record_external/record_node (frontend side), which merge `media_record_fields(...)`.
- `SessionStore`: blobs pass through `media_pack`/`media_unpack`, so bytes round-trip. `export_json()` returns the packed (JSON-safe) form, and `import_json()` unpacks it.
- HAR: `build_har` writes media as `content: {text: <b64>, encoding: 'base64', size: len(bytes)}`. `parse_har` decodes base64 content: media gets `resp_bytes` + `resp_size=len(bytes)` with a latin-1 `resp_body` view; non-media binary gets a decoded text body.
- `SiteNode.resp_bytes` is now set for ALL media in scan.py (still also for `.git/index`), and serialised as `to_dict()['resp_bytes_b64']`.

### settings
- `DEFAULT_SETTINGS['show_media'] = True`; `get_show_media(settings=None) -> bool`; `set_show_media(on, settings=None)`. Shared by Proxy/Fuzzer/Repeater/History. Both use the live app settings dict (the explicit `settings` arg, else `_HUD_APP.settings`) when available, so the app's next save can't revert the toggle. `set_show_media` also persists to the settings file. Headless, they fall back to the file only.

### syntax.py
- `detect_lang(ctype, text) -> 'http-headers'|'js'|'json'|'html'|'xml'|'css'|'form'|'text'`. Content-Type decides first, then sniffing (request/status line or ≥2 `Name: value` lines → http-headers).
- `highlight_spans(text, lang) -> list[(tag, start, end)]`: Python-str char offsets, **sorted and non-overlapping**. Aliases `'javascript'`→js and `'http'`→http-headers. Returns `[]` for `'text'`, unknown langs, or `len(text) > SYNTAX_MAX_CHARS` (1 000 000, alias `MAX_HIGHLIGHT_CHARS`). About 0.2–0.6 s at 1 MB.
  - JS: keyword / string (incl. template) / number / comment / regex (context-aware vs division) / boolean_null / punct. Identifiers get no span (they stay black).
  - JSON: json_key / string / number / boolean_null / punct.
  - HTML/XML: tag (`<name`, `>`, `/>`, doctype/PI), attr, punct `=`, attrval, comment, CDATA→string, entities→keyword. `<script>`/`<style>` bodies are highlighted as JS/CSS (JSON for `type=…json`).
  - CSS: tag (selectors), attr (properties), attrval (word values such as `red`/`auto`), number (incl. `#hex`, units), keyword (`@rules`, `!important`), string, comment, punct.
  - form: attr `=` attrval `&`.
  - http-headers: method / url / keyword (HTTP version) / status (code + reason) / header_name / punct `:` / header_value. A body after the blank line is highlighted by its Content-Type.
- `SYNTAX_TAGS` (tuple of all 16 tags). `SYNTAX_COLORS[tag] = {'foreground': '#hex', 'font_style': 'normal'|'bold'|'italic'|'bold italic'}`, modelled on ZAP's RSyntaxTextArea: keyword #0000FF bold, string #A31515, number #6F008A, comment #008000 italic, tag #0000FF, attr #FF0000, attrval #0000FF, header_name #000080 bold, status #6F008A bold, method #0000FF bold.

---

## Proxy port collision + CA trust (Linux + WSL; native Windows dropped)

**Platform decision:** MitMagick supports Linux and WSL only. The native-Windows code (App Paths lookup, Windows certificate store, SO_EXCLUSIVEADDRUSE, os.startfile) was removed.

**Port collision (the user's original bug was a WSL port clash):** start() must never leave a silently dead proxy.
- `InterceptProxy.start()`: after binding, `self.port` = the actually bound port (port=0 works), then a **self-probe**. `probe()` sends `GET /__mitmagick_probe__/<nonce>` (`PROXY_PROBE_PREFIX`) and only our handler echoes the nonce; on a mismatch start() stops and returns False. `InterceptProxy.last_error` (str) holds the reason (bind error or "another program answers…").
- On Linux, `allow_reuse_address=True` (fast restart) still refuses a port that is actively listening, so a held port fails at bind.
- `InterceptProxy.start_any(tries=20) -> bool`: start(), else the next free port (`self.port` updated; `last_error` keeps the original reason).
- app.py `_start_proxy(startup=False)`: used at startup and by Open Browser. A messagebox reports a port change or a failure, and Open Browser refuses to launch when the proxy isn't running. `_proxy_node` reports record_flow exceptions in the status line/log instead of swallowing them.

**CA trust:** MitMagick launches Firefox in its OWN profile (`~/.mitmagick/browser-profile`), so a CA imported into the user's everyday profile never applies.
| helper (proxy.py) | behaviour |
|---|---|
| `find_browser('firefox'\|'chromium') -> str\|None` | PATH (`firefox`, `firefox-esr` / `chromium`, `chromium-browser`, `google-chrome`, `chrome`, `microsoft-edge`), plus the /Applications bundles on macOS |
| `find_nss_certutil() -> str\|None` | `which('certutil')` |
| `install_ca_into_nss_profile(profile, path=None) -> bool` | NSS `certutil -A -n 'MitMagick Proxy CA' -t C,, -i <crt> -d sql:<profile>` |
| `install_ca_linux_system(interactive=False) -> bool` | Linux only. Non-interactive: `sudo -n`, then pkexec; interactive: pkexec, then sudo. Runs `install -m644 <crt> PROXY_CA_SYS_DST && update-ca-certificates` |
| `ca_trusted_by_os() -> bool` | Linux: PROXY_CA_SYS_DST exists; else False |
| `install_ca_os_trust(interactive=False) -> bool` | Linux system store; macOS `security add-trusted-cert` (interactive only) |
| `ca_trust_hint(platform=None) -> str` | Explains the dedicated profile, plus the Linux fix steps (Settings ▸ Proxy ▸ Install into system trust / `sudo apt install libnss3-tools`) or the macOS keychain steps, plus the CA path for manual import |

`app._ensure_firefox_ca_trust(profile)` (Linux primary path): tries the NSS certutil import into the profile, then `ca_trusted_by_os()`, then `install_ca_os_trust()` (sudo -n / pkexec), and only then warns with `ca_trust_hint()`. Firefox reads the system store via `security.enterprise_roots.enabled` (in user.js). `_install_ca_into_firefox_profile` and `_install_ca_system_noninteractive` remain as thin wrappers.
