# MitMagick — ZAP-Parity Test Plan

Owner: Quality Analyst. Scope: the ~16 ZAP-parity features (proxy, session/context
model, manual-testing workflow, discovery, reporting). **Out of scope:** vuln-scan,
scripting, automation, API/CLI.

## Conventions

- **Unit** = pure/importable logic, run headless under `pytest`, no Tk mainloop, no
  network. Lives in `tests/`.
- **Manual** = GUI/dialog/overlay behavior that needs a running app; captured as a
  numbered checklist in `tests/manual/` with expected results.
- Fixtures live in `tests/fixtures/` and must align to backend's published schemas
  (Contexts/Users/session-mgmt, credential dict, history annotations). **These are
  placeholders until those schemas land — flagged ⚠ below.**
- The package is assembled by `mitmagick/__init__.py` exec-ing files into one shared
  namespace. ⚠ **Open risk:** modules are not independently importable. I need
  backend to expose the testable logic as import-safe functions/classes (no Tk at
  import time, no reliance on package-global `tk`, `requests`, etc.) or provide a
  documented headless import entrypoint. Tracking this as blocker **Q-IMP-1**.

---

## 1. Proxy — WebSocket + SSE intercept/edit/replay/fuzz
- **Unit:** WS frame parse/serialize (opcode, mask, fragmentation, close codes);
  SSE event-stream parse (`event:`/`data:`/`id:`/`retry:`, multiline data, comment
  lines); edited-frame re-encode round-trip; fuzz substitution preserves framing.
- **Manual:** intercept pause/forward/drop of a live WS/SSE stream in the UI;
  replay of an edited frame reaches server; fuzz run over a WS message.
- ⚠ Under-specified: does "replay" re-open a socket or reuse the live one? Need the
  replay semantics from backend.

## 2. Proxy — conditional breakpoints (URL/regex/method/header/body)
- **Unit:** breakpoint matcher against crafted flows: exact URL, regex URL, method,
  header name+value (case-insensitivity), body substring/regex; AND/OR combination
  of conditions; negative matches; malformed regex handled gracefully.
- **Manual:** breakpoint actually halts a matching flow in the intercept view.

## 3. Proxy — Replacer global rewrite rules
- **Unit:** rule application to `ProxyFlow` req/resp — match on header/body/URL,
  add/replace/remove, request-only vs response-only vs both, regex vs literal,
  rule ordering, enable/disable flag, no-op when no match. Content-Length
  recomputed after body rewrite.
- **Manual:** a live request shows the rewrite applied end-to-end.

## 4. Proxy — HAR import / export
- **Unit (import):** parse HAR 1.2 into flows/SiteNodes — entries→req/resp,
  headers array→dict, base64 vs text body content, query params, redirects,
  timings ignored gracefully; malformed/partial HAR rejected with clear error;
  empty HAR; round-trip into the graph model (`SiteNode.from_dict` shape).
- **Unit (export):** `build_har(records, app_version)` (reverse of `parse_har`)
  — HAR 1.2 log; the round-trip `parse_har(build_har(recs))` preserves
  method/url/status/headers/bodies/httpVersion for HTTP/1.1 and HTTP/2;
  `build_har([])` / `build_har(None)` tolerant. (`test_build_har.py`.)
- **Manual:** Proxy panel ▸ Options ▾ — **HAR group**: Import HAR populates
  history + graph; Export HAR writes a `.har` of the current history (empty
  history → showinfo, no file). Round-trip by re-importing the exported file.
  (Both relocated into the Proxy panel's Options ▾ dropdown; wired as
  `ProxyPanel(on_import_har=app.import_har, on_export_har=app.export_har)`.)
- Fixture: `tests/fixtures/sample.har` (small, hand-built).

## 5. History — per-item tags/notes/flags
- **Unit:** annotation CRUD on a history item; persistence through SQLite
  round-trip; flag enum values; tags are a set (dedup, order-independent).
- **Manual:** context-menu tag/note/flag on a history row survives reload.
- ⚠ Needs backend's history-annotation schema (**Q-SCHEMA-1**).

## 6. History — rich filter
- **Unit:** filter predicate over an item list by method, status range, MIME,
  host, tag, flag, has-note; combined filters are AND; empty filter = pass-all.
- **Manual:** filter bar narrows the visible history table live.

## 7. History — full-text regex search over req+resp bodies
- **Unit:** regex search across request AND response bodies; case flag; match in
  only-request / only-response / neither; binary body skipped safely; invalid
  regex surfaced not crashed; large-body performance sanity.
- **Manual:** search box highlights/filters matching items.

## 8. History — two-message diff/compare
- **Unit:** diff of two raw HTTP messages → structured line diff (added/removed/
  changed) for request line, headers (order-insensitive option), body; identical
  messages → empty diff.
- **Manual:** select two rows → compare view renders side-by-side.

## 9. Session/context — Contexts, Users, Force-User, session-mgmt methods
- **Unit:** Context model (in-scope/out-of-scope regex include/exclude eval);
  User model (per-context creds); Force-User selects a user for outgoing traffic;
  session-management method strategies (cookie-based, header/token-based) applied
  to a flow; serialization round-trip.
- **Manual:** define context+users in dialog, enable Force-User, confirm traffic
  carries that user's session.
- ⚠ Hard dependency on backend's Contexts/Users/session-mgmt schema
  (**Q-SCHEMA-2**) — biggest under-specified area. Flagging early.
- **RESOLVED (was integration-pass gap):** `test_force_user.py` — Force-User now
  SHAPES outgoing
  traffic (it currently only changes state). Backend is adding a PURE decision
  callable — confirmed shape
  `forced_auth_for(active_context, forced_user, url) -> (headers, transport_kwargs)`
  (plain data; relay/scanner just apply it). Planned unit matrix
  (`test_force_user.py`, drops in on the final signature):
  1. forced-user header cred (bearer/basic/apikey/cookie) + in-scope URL →
     expected Authorization/header/cookie present;
  2. out-of-scope URL → request unchanged (no cred injected);
  3. no forced user selected → unchanged (today's behavior preserved);
  4. no active context → unchanged;
  5. forced-user mTLS → transport kwargs attached (cert/verify), via
     `auth_requests_kwargs` semantics already pinned in `test_auth_kwargs.py`;
  6. forced-user NTLM with lib absent → graceful (no crash, `_auth_error`),
     request sent unauthenticated.
  Regression guard: the no-context / no-force-user path must produce byte-for-byte
  what the pre-feature relay produced.

## 10. Session/context — SQLite autosave + save/snapshot/reload (+ JSON export)
- **Unit:** schema create/migrate; autosave writes; explicit save; named snapshot
  create/list/reload; reload reconstructs graph+history+contexts identically
  (deep-equal round-trip); concurrent-write safety (autosave vs manual save);
  corrupt/locked DB handled; **existing JSON export still round-trips** (regression
  against `SiteNode.to_dict`/`from_dict`).
- **Manual:** kill app mid-session, reopen, state restored from autosave.
- ⚠ Need the DB file location + schema version strategy (**Q-DB-1**).

## 11. Auth — NTLM + client-cert/mTLS (plus existing Bearer/Basic/Form/API-key/Cookie)
- **Unit:** credential dict → correct auth application; NTLM type-1/type-3 message
  shape (can use a known vector); mTLS loads cert+key, attaches to the request
  session; regression: existing 6 auth modes unchanged by the new dict shape.
- **Manual:** real NTLM endpoint handshake; mTLS against a cert-required endpoint.
- ⚠ Needs backend's unified credential-dict schema (**Q-SCHEMA-3**). NTLM/mTLS
  live tests need a test server — manual only for the network leg.

## 12. Discovery — robots.txt / sitemap.xml / VCS-metadata as crawl seeds
- **Unit:** robots parse (`Disallow`/`Allow`/`Sitemap:` extraction, wildcards,
  comments); sitemap.xml + sitemap-index + gzipped sitemap → URL list; VCS
  metadata (`.git/config`, `.git/HEAD`, `.svn/entries`) → seed URLs; each emits
  in-scope seeds only; malformed input yields [] not crash. There is an existing
  `_fp_probe_robots` in fingerprint.py — unit-test the seed-extraction path and
  check for overlap/reuse.
- **Manual:** a scan seeded from a site's robots/sitemap discovers the extra nodes.

## 13. Discovery — anti-CSRF token auto-refresh on replay/fuzz
- **Unit:** token detection in forms/headers (common names + configurable regex);
  extraction from a fetched page; injection into the replayed/fuzzed request;
  refresh fires per-request during fuzz; no-token case is a clean pass-through.
- **Manual:** fuzz a CSRF-protected form, confirm each request carries a fresh
  token and is accepted.

## 14. Fuzzer — payload generators + per-payload processors
- **Unit:** generators — file (line-by-line, encoding, blank/comment skip),
  regex (expansion/bounded sampling), number-range (start/stop/step, zero-pad,
  hex); processors — per-payload transform chain (url-encode, base64, hash,
  prefix/suffix, case), order preserved, generator×processor composition.
- **Manual:** run a fuzz with a file generator + url-encode processor end-to-end.

## 15. Reports — HTML / Markdown / XML-JSON export
- **Unit:** each exporter from a fixed graph+findings fixture → valid output
  (HTML parses, Markdown structure, XML well-formed/schema, JSON matches schema);
  empty-project export; special chars escaped (no HTML/XML injection from node
  data); deterministic output for diffable snapshots.
- **Manual:** generated report opens/renders correctly in a browser/viewer.

## 17. Media display + "Show media" toggle (Options ▾ in Proxy/Fuzzer/Repeater/History)
- **Unit (`test_media.py`):** `detect_media` by magic bytes (PNG/JPEG/GIF/WEBP/
  SVG/MP3 ID3+raw/OGG/WAV/MP4/WEBM, fixtures in `fixtures/media/`), by
  Content-Type, magic winning over a wrong ctype, `data:` URIs in HTML/CSS,
  non-media → `[]`, truncated magic doesn't crash; `sniff_mime`/`media_kind`/
  `media_ext`; `write_temp` (MEDIA_DIR patched to a temp dir); `open_external`
  (Popen mocked, non-blocking, failure → False); `media_record_fields` + 25 MB
  cap; `resp_bytes` round-trip through SessionStore (incl. reopen and
  export/import_json), build_har/parse_har (base64 content), and SiteNode; the
  `show_media` setting (default True, persists, keeps other keys).
- **Manual:** `manual/checklist-media-syntax.md` §A–D, F.

## 18. ZAP-style syntax highlighting
- **Unit (`test_syntax.py`):** span invariants (sorted, non-overlapping, in
  bounds, known tag) for every language × every sample; JS keywords vs
  identifiers/strings/comments (`var foo = "x"; // c`); JSON keys vs values;
  HTML/XML tags, attrs, values and comments; HTTP method/url/status/header
  name/value (LF + CRLF); form pairs; `detect_lang` by ctype + sniffing; colour
  table shape; `SYNTAX_MAX_CHARS` cap → `[]`; 300 KB per-lang time budget;
  pathological inputs (catastrophic-backtracking guard).
- **Manual:** `manual/checklist-media-syntax.md` §E (re-highlight after edit,
  tag priority vs selection, large bodies).

## 19. Proxy port collision + CA trust (Linux + WSL; native Windows dropped)
Scope decision (PM): MitMagick targets **Linux and WSL only**. There's no native
Windows build or .exe, and win32 code paths and their tests were removed.
- **Port collision (the WSL scenario):** another MitMagick/tool already on the
  proxy port, or a port forwarded between WSL and Windows, must never leave a
  silently dead proxy. `test_proxy_capture.py`: HTTP GET/POST + HTTPS MITM (temp
  CA) → `on_node` → History row via `ProxyPanel.record_flow`; held port (with/
  without SO_REUSEADDR) → `start()` False + reported; self-probe (`probe()`,
  never recorded or trapped by intercept/scope/breakpoints, rejects a foreign
  answerer); `port=0` reports the real port; `start_any()` moves on, keeps the
  original `last_error` and still captures; `app._start_proxy` dialogs
  (silent / port changed / failed / deferred at startup); `_open_browser`
  refuses a dead proxy and uses the bound port; `_proxy_node` surfaces
  `record_flow` errors.
- **CA trust:** `test_ca_trust.py`: NSS import into MitMagick's OWN profile
  (`sql:<profile>`); NSS failing but the CA already in the system store → no
  prompt; no certutil → `sudo -n`, then pkexec; warning (with CA path +
  libnss3-tools hint) only when everything fails; user.js proxy +
  enterprise-roots prefs.
- **WSL media open:** `test_media.OpenExternal` / `WslDetection`: wslview →
  `wslpath -w` + explorer.exe → xdg-open, with stdio detached, never blocking,
  and a timeout on wslpath; plain Linux → xdg-open; `/proc/version` detection
  (WSL1/WSL2/plain/unreadable).
- **Manual:** WSL: Open Browser → Firefox (MitMagick profile) loads HTTPS with no
  CA warning, and rows appear in History; with the port already taken, a dialog
  announces the new port.

---

## Cross-cutting
- **Regression suite:** existing JSON save/load, existing auth modes, existing
  proxy request/response parse (`_read_http_message` chunked+CL), `SiteNode`
  round-trip — guard against the new work breaking them.
- **Fixtures index:** `tests/fixtures/` — sample.har, robots.txt, sitemap.xml(+gz),
  wordlist.txt, two-message diff pair, sample graph JSON, report golden files.

## Open questions / blockers (sent to PM)
- **Q-IMP-1** (blocker): headless-importable logic or a documented test entrypoint,
  given the exec-into-one-namespace assembly.
- **Q-SCHEMA-1/2/3:** history-annotation, Contexts/Users/session-mgmt, and unified
  credential-dict schemas from backend — fixtures are placeholders until these land.
- **Q-DB-1:** SQLite file location + schema-version/migration strategy.
- **Replay semantics** for WS/SSE (new socket vs live reuse).

## Highest-risk / under-specified (flagged early)
1. Session/context model (#9) — richest new model, most dependencies, least spec.
2. SQLite autosave/snapshot (#10) — persistence + concurrency + must not regress JSON.
3. Importability (Q-IMP-1) — gates *all* unit testing.
4. WS/SSE intercept (#1) — stateful streaming, replay semantics unclear.
